//! Bounded P2 Auto-RAG event queue ingestion, stepping, and per-policy dispatch.

use super::{
    DEFAULT_AUTO_RAG_BATCH_LIMIT,
    backfill::{BucketBinding, DEFAULT_BACKFILL_PAGE_LIMIT},
    runtime::{AutoRagQueueStats, AutoRagRuntime, MAX_POLICY_REVISION_RETRIES, QueuedAutoRagItem},
};
use contracts::{
    auto_rag::{
        AUTO_RAG_POLICY_PREFIX, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy,
        BucketAutoIndexJobRecord,
    },
    events::CloudEvent,
};
use model::{DatasetId, Error, Result, io};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::Ordering},
};
use table::auto_rag::{AutoRagProcessOutcome, PolicyRevisionSuperseded, worker::PolicySnapshot};

/// Fixed physical-row budget per `process_lock` slice during event policy selection.
pub(super) const POLICY_SELECTION_PAGE_LIMIT: usize = 16;

enum ItemProgress {
    Yielded,
    Done,
}

enum Hydration {
    /// Caller-supplied bytes, authoritative source, Delete, or no object reader.
    Caller,
    /// Reader result not yet fetched for the current selection's size limit.
    Pending { max_object_bytes: u64 },
    /// Reader returned `Ok(bytes)` for the current selection.
    Ready(Option<Vec<u8>>),
    /// Reader returned `Err(error)` for the current selection.
    Failed(Error),
}

enum TraversalPhase {
    Sizing {
        start_cursor: Option<Vec<u8>>,
        cursor: Option<Vec<u8>>,
        max_object_bytes: u64,
        page_ids: VecDeque<String>,
        overflow: bool,
    },
    Dispatch {
        cursor: Option<Vec<u8>>,
        eof: bool,
        page_ids: VecDeque<String>,
        hydration: Hydration,
    },
}

pub(super) struct PolicyTraversal {
    snap: Option<PolicySnapshot>,
    phase: TraversalPhase,
}

impl AutoRagRuntime {
    /// Non-blocking enqueue onto the bounded P2 Auto-RAG queue (`Ok(false)` when full).
    pub fn enqueue_cloud_event(&self, event: CloudEvent, payload: Option<Vec<u8>>) -> Result<bool> {
        let item = Self::cloud_event_item(event, payload)?;
        let enqueued = self.try_push_queue(item);
        if enqueued {
            self.enqueued_total.fetch_add(1, Ordering::Relaxed);
            self.wake_signal.wake();
        } else {
            self.dropped_full_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(enqueued)
    }

    /// Finish processing an outbox event before its owner advances the durable cursor.
    pub fn process_outbox_event(&self, event: CloudEvent) -> Result<()> {
        let mut item = Self::cloud_event_item(event, None)?;
        loop {
            let _guard = self.process_lock.lock();
            match self.step_item_locked(&mut item) {
                Ok(ItemProgress::Done) => {
                    self.processed_events_total.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Ok(ItemProgress::Yielded) => continue,
                Err(err) => {
                    self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
    }

    fn cloud_event_item(event: CloudEvent, payload: Option<Vec<u8>>) -> Result<QueuedAutoRagItem> {
        let dataset_hint = event
            .data
            .get("dataset_id")
            .and_then(|v| v.as_u64())
            .filter(|&id| id != 0)
            .map(DatasetId);
        let mut event = AutoRagObjectEvent::from_cloud_event(&event, payload)?;
        if event.kind == AutoRagEventKind::Delete {
            event.payload = None;
        }
        Ok(QueuedAutoRagItem {
            event,
            dataset_hint,
            traversal: None,
        })
    }

    fn try_push_queue(&self, item: QueuedAutoRagItem) -> bool {
        let mut guard = self.queue.lock();
        if guard.len() >= self.queue_capacity {
            return false;
        }
        guard.push_back(Arc::new(Mutex::new(item)));
        true
    }

    /// Drain up to `limit` queued events under `io::Class::Background` (P2),
    /// releasing `process_lock` between bounded slices and before advancing one repair turn.
    pub fn step_once(&self, limit: usize) -> Result<usize> {
        let limit = limit.max(1);
        let count = self.queue.lock().len().min(limit);
        let (recovered, work) = {
            let mut recovered = 0usize;
            let mut did_recover = false;
            let mut processed = 0usize;
            let mut work = 0usize;
            let mut yielded = false;
            while !yielded && (!did_recover || processed < count) {
                let _guard = self.process_lock.lock();
                if !did_recover {
                    did_recover = true;
                    // Recovery gates the head event. A blocked pass leaves it queued just like
                    // a failed policy read, while idle recovery has no event to charge.
                    recovered = self
                        .zero_egress_worker()
                        .recover_publications(limit.clamp(1, 16))
                        .inspect_err(|_| {
                            if count > 0 {
                                self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                            }
                        })?;
                }
                if processed >= count {
                    break;
                }
                // Keep the head in the queue until it completes, including in the capacity
                // check. Producers can append while the worker performs I/O.
                let Some(item) = self.queue.lock().front().cloned() else {
                    break;
                };
                match self.step_item_locked(&mut item.lock()) {
                    Ok(ItemProgress::Done) => {
                        self.queue.lock().pop_front();
                        self.processed_events_total.fetch_add(1, Ordering::Relaxed);
                        processed += 1;
                        work += 1;
                    }
                    Ok(ItemProgress::Yielded) => {
                        work += 1;
                        yielded = true;
                    }
                    Err(err) => {
                        self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                        return Err(err);
                    }
                }
            }
            (recovered, work)
        };
        let job_work = {
            let _guard = self.process_lock.lock();
            self.step_bucket_jobs_locked(DEFAULT_BACKFILL_PAGE_LIMIT)?
        };
        Ok(work.saturating_add(job_work).saturating_add(recovered))
    }

    /// Drain all currently queued Auto-RAG events (useful for deterministic test verification).
    pub fn drain_pending(&self) -> Result<usize> {
        let mut total = 0usize;
        loop {
            let n = self.step_once(DEFAULT_AUTO_RAG_BATCH_LIMIT)?;
            total = total.saturating_add(n);
            if n == 0 {
                return Ok(total);
            }
        }
    }

    pub fn queue_stats(&self) -> AutoRagQueueStats {
        let queue_len = self.queue.lock().len();
        AutoRagQueueStats {
            enqueued_total: self.enqueued_total.load(Ordering::Relaxed),
            dropped_full_total: self.dropped_full_total.load(Ordering::Relaxed),
            processed_events_total: self.processed_events_total.load(Ordering::Relaxed),
            failed_events_total: self.failed_events_total.load(Ordering::Relaxed),
            queue_len,
        }
    }

    fn step_item_locked(&self, item: &mut QueuedAutoRagItem) -> Result<ItemProgress> {
        io::with_class(io::Class::Background, || {
            let worker = self.zero_egress_worker();
            let authority = worker.has_source();
            let mut reset = false;
            let result = self.advance_item_slice(&worker, authority, item, &mut reset);
            if reset || matches!(result, Ok(ItemProgress::Done)) {
                item.traversal = None;
            }
            result
        })
    }

    fn advance_item_slice(
        &self,
        worker: &table::auto_rag::AutoRagWorker,
        authority: bool,
        item: &mut QueuedAutoRagItem,
        reset: &mut bool,
    ) -> Result<ItemProgress> {
        let traversal = match &mut item.traversal {
            Some(traversal) => traversal,
            slot @ None => {
                let needs_sizing = !authority
                    && item.event.kind == AutoRagEventKind::Put
                    && item.event.payload.is_none()
                    && self.reader.load().is_some();
                let phase = if needs_sizing {
                    TraversalPhase::Sizing {
                        start_cursor: None,
                        cursor: None,
                        max_object_bytes: 0,
                        page_ids: VecDeque::new(),
                        overflow: false,
                    }
                } else {
                    TraversalPhase::Dispatch {
                        cursor: None,
                        eof: false,
                        page_ids: VecDeque::new(),
                        hydration: Hydration::Caller,
                    }
                };
                slot.insert(PolicyTraversal {
                    snap: Some(worker.policy_snapshot()?),
                    phase,
                })
            }
        };
        let mut rows_left = POLICY_SELECTION_PAGE_LIMIT;
        let event = &mut item.event;
        let dataset_hint = item.dataset_hint;
        if let TraversalPhase::Sizing {
            start_cursor,
            cursor,
            max_object_bytes,
            page_ids,
            overflow,
        } = &mut traversal.phase
        {
            let snap = match &mut traversal.snap {
                Some(snap) => snap,
                None => traversal.snap.insert(worker.policy_snapshot()?),
            };
            let (raw, next_after) = match snap.visit_page(cursor.as_deref(), rows_left, |policy| {
                if policy.matches_object(&event.bucket, &event.object_key) {
                    *max_object_bytes = (*max_object_bytes).max(policy.max_object_bytes);
                    if page_ids.len() < POLICY_SELECTION_PAGE_LIMIT {
                        page_ids.push_back(policy.policy_id);
                    } else {
                        *overflow = true;
                    }
                }
                Ok(())
            }) {
                Ok(page) => page,
                Err(err) => {
                    traversal.snap = None;
                    if let Some(start) = start_cursor.as_ref() {
                        *cursor = Some(start.clone());
                        *max_object_bytes = 0;
                        page_ids.clear();
                        *overflow = false;
                    } else {
                        *reset = true;
                    }
                    return Err(err);
                }
            };
            rows_left = rows_left.saturating_sub(raw);
            if let Some(next) = next_after {
                *cursor = Some(next);
                return Ok(ItemProgress::Yielded);
            }
            if page_ids.is_empty() {
                return Ok(ItemProgress::Done);
            }
            let (next_cursor, eof) = if *overflow {
                let after = page_ids
                    .back()
                    .map(|id| [AUTO_RAG_POLICY_PREFIX, id.as_bytes()].concat());
                (after, false)
            } else {
                (None, true)
            };
            traversal.phase = TraversalPhase::Dispatch {
                cursor: next_cursor,
                eof,
                page_ids: std::mem::take(page_ids),
                hydration: Hydration::Pending {
                    max_object_bytes: *max_object_bytes,
                },
            };
            if rows_left == 0 {
                return Ok(ItemProgress::Yielded);
            }
        }
        let TraversalPhase::Dispatch {
            cursor,
            eof,
            page_ids,
            hydration,
        } = &mut traversal.phase
        else {
            unreachable!()
        };
        if let Hydration::Pending { max_object_bytes } = *hydration {
            *hydration =
                if authority || event.kind != AutoRagEventKind::Put || event.payload.is_some() {
                    Hydration::Caller
                } else if let Some(reader) = self.reader.load().as_deref() {
                    match reader.read_object(
                        &event.bucket,
                        &event.object_key,
                        dataset_hint,
                        max_object_bytes,
                    ) {
                        Ok(bytes) => Hydration::Ready(bytes),
                        Err(error) => Hydration::Failed(error),
                    }
                } else {
                    Hydration::Ready(None)
                };
        }
        if page_ids.is_empty() && !*eof {
            let snap = match &mut traversal.snap {
                Some(snap) => snap,
                None => traversal.snap.insert(worker.policy_snapshot()?),
            };
            // Stage matches locally and commit them with cursor/EOF only after a
            // clean visit; drop snapshot on scan error so retries observe
            // repaired rows without replaying pages completed before `cursor`.
            // Derived hydration is discarded and re-sized from `cursor` too.
            let mut selected = VecDeque::new();
            let (_, next_after) = match snap.visit_page(cursor.as_deref(), rows_left, |policy| {
                if policy.matches_object(&event.bucket, &event.object_key) {
                    selected.push_back(policy.policy_id);
                }
                Ok(())
            }) {
                Ok(page) => page,
                Err(err) => {
                    traversal.snap = None;
                    if !matches!(hydration, Hydration::Caller) {
                        traversal.phase = TraversalPhase::Sizing {
                            start_cursor: cursor.clone(),
                            cursor: cursor.take(),
                            max_object_bytes: 0,
                            page_ids: VecDeque::new(),
                            overflow: false,
                        };
                    }
                    return Err(err);
                }
            };
            *page_ids = selected;
            match next_after {
                Some(next) => *cursor = Some(next),
                None => *eof = true,
            }
        }
        let read_error = match hydration {
            Hydration::Caller => None,
            Hydration::Ready(bytes) => {
                debug_assert!(event.payload.is_none());
                std::mem::swap(&mut event.payload, bytes);
                None
            }
            Hydration::Failed(error) => Some(&*error),
            Hydration::Pending { .. } => unreachable!(),
        };
        let result = self.dispatch_page_ids(page_ids, event, dataset_hint, read_error);
        if let Hydration::Ready(bytes) = hydration {
            std::mem::swap(&mut event.payload, bytes);
        }
        result?;
        Ok(if *eof {
            ItemProgress::Done
        } else {
            ItemProgress::Yielded
        })
    }

    fn dispatch_page_ids(
        &self,
        page_ids: &mut VecDeque<String>,
        event: &AutoRagObjectEvent,
        dataset_hint: Option<DatasetId>,
        read_error: Option<&Error>,
    ) -> Result<()> {
        while let Some(policy_id) = page_ids.front() {
            if let Some(outcome) =
                self.process_policy_event_locked(policy_id, event, dataset_hint, read_error)?
                && !outcome.succeeded
            {
                self.failed_events_total.fetch_add(1, Ordering::Relaxed);
            }
            // A retry only visits unfinished policies. Failed outcomes are durably in DLQ.
            page_ids.pop_front();
        }
        Ok(())
    }

    fn process_policy_event_locked(
        &self,
        policy_id: &str,
        full_evt: &AutoRagObjectEvent,
        dataset: Option<DatasetId>,
        read_error: Option<&Error>,
    ) -> Result<Option<AutoRagProcessOutcome>> {
        for _ in 0..MAX_POLICY_REVISION_RETRIES {
            let expected_epoch = *self.policy_gate.read();
            let Some(policy) = self.get_policy(policy_id)? else {
                return Ok(None);
            };
            if !policy.matches_object(&full_evt.bucket, &full_evt.object_key)
                || (policy.source_owner.is_none() && self.zero_egress_worker().has_source())
            {
                return Ok(None);
            }
            self.check_binding(&policy)?;
            let failure_worker = self.zero_egress_worker().with_dataset(dataset);
            if let Some(error) = read_error {
                return failure_worker
                    .record_policy_failure(&policy, full_evt, error)
                    .map(Some);
            }
            // Even a delete may reconcile to a new, present object.
            let kind = if failure_worker.has_source() {
                AutoRagEventKind::Put
            } else {
                full_evt.kind
            };
            if self.enrolled
                && contracts::auto_rag::is_bucket_auto_index_policy_id(&policy.policy_id)
                && policy.policy_id
                    == contracts::auto_rag::bucket_auto_index_policy_id(&policy.source_bucket)?
                && let Some(intent) = self
                    .zero_egress_worker()
                    .get_bucket_creation_intent(&policy.source_bucket)?
            {
                self.finish_initial_create_fenced(&policy, &intent, expected_epoch)?;
            }
            let mut bucket_job = self.bucket_job_for_policy(&policy)?;
            if let Some(job) = bucket_job.as_mut() {
                if let BucketBinding::Broken(err) = self.recover_bucket_binding(&policy, job)? {
                    return failure_worker
                        .record_policy_failure(&policy, full_evt, &err)
                        .map(Some);
                }
                // A partial page may already have committed objects beyond the
                // saved cursor. Track every change, including those keys.
                if let Some(pending) = &job.pending_generation {
                    self.zero_egress_worker().mark_generation_dirty(
                        policy_id,
                        pending.generation,
                        &full_evt.object_key,
                    )?;
                }
            }
            let serving = bucket_job
                .as_ref()
                .filter(|job| {
                    kind == AutoRagEventKind::Put
                        && policy.provider_fingerprint() != job.active_provider_fingerprint
                })
                .map(|job| {
                    Self::serving_policy(
                        &policy,
                        job,
                        &self.catalog_port().get_table_by_id(job.active_table_id)?,
                    )
                })
                .transpose();
            let (policy, worker) = match serving.and_then(|serving| {
                let selected = serving.as_ref().unwrap_or(&policy);
                self.worker_for_policy_event(selected, kind, expected_epoch)
                    .map(|worker| (serving, worker))
            }) {
                Ok((serving, worker)) => (serving.unwrap_or(policy), worker),
                Err(err) => {
                    if self.policy_epoch.load(Ordering::Acquire) != expected_epoch {
                        continue;
                    }
                    return failure_worker
                        .record_policy_failure(&policy, full_evt, &err)
                        .map(Some);
                }
            };
            let worker = match dataset {
                Some(id) => worker.with_dataset(Some(id)),
                None => worker,
            };
            let dispatch = if let Some(job) = bucket_job {
                worker
                    .process_event_for_generation(
                        &policy,
                        full_evt,
                        Some(job.active_table_id),
                        job.active_generation,
                        true,
                    )
                    .map(Some)
            } else {
                worker.process_event_for_policy(&policy, full_evt)
            };
            match dispatch {
                Ok(outcome) => {
                    if outcome.as_ref().is_some_and(|o| o.succeeded) {
                        self.invalidate_reconcile_key(
                            &policy.source_bucket,
                            &policy.policy_id,
                            &full_evt.object_key,
                        );
                    }
                    return Ok(outcome);
                }
                Err(err) if PolicyRevisionSuperseded::is_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        let Some(policy) = self.get_policy(policy_id)? else {
            return Ok(None);
        };
        if !policy.matches_object(&full_evt.bucket, &full_evt.object_key) {
            return Ok(None);
        }
        let err = Error::conflict("auto-rag policy changed concurrently during dispatch");
        self.zero_egress_worker()
            .record_policy_failure(&policy, full_evt, &err)
            .map(Some)
    }

    /// The stored policy describes the requested reindex. Until binding commits,
    /// use only a trusted provider matching the serving generation's fingerprint.
    pub(super) fn serving_policy(
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
        schema: &contracts::table::TableSchema,
    ) -> Result<AutoRagPolicy> {
        if job.policy_id != policy.policy_id
            || job.target_table != schema.name
            || job.active_table_id != schema.id
        {
            return Err(Error::conflict("stale generation"));
        }
        let mut serving = policy.clone();
        serving.sparse_bm25 = !schema.sparse_indexes.is_empty();
        serving.sparse_index_name = schema
            .sparse_indexes
            .first()
            .map(|index| index.name.clone());
        serving.vector_index_name = schema
            .vector_indexes
            .first()
            .map(|index| index.name.clone());
        let dense = schema.vector_indexes.first();
        let binding = dense.and_then(|v| v.embedding.as_ref());
        if binding.is_some_and(|b| {
            b.source.as_ref().map(|s| &s.policy_id) != Some(&policy.policy_id)
                || b.generation != job.active_generation
        }) {
            return Err(Error::conflict("stale index binding"));
        }
        serving.provider_id = binding.map(|b| b.provider_id.clone());
        serving.provider_dims = dense.map(|v| usize::from(v.dimension));
        if serving.provider_fingerprint() == job.active_provider_fingerprint {
            return Ok(serving);
        }
        Err(Error::conflict("serving generation provider unavailable"))
    }
}
