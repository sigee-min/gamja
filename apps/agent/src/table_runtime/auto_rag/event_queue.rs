//! Bounded P2 Auto-RAG event queue ingestion, stepping, and per-policy dispatch.

use super::{
    DEFAULT_AUTO_RAG_BATCH_LIMIT,
    backfill::{BucketBinding, DEFAULT_BACKFILL_PAGE_LIMIT},
    runtime::{
        AutoRagQueueStats, AutoRagRuntime, MAX_POLICY_REVISION_RETRIES, PendingPolicies,
        QueuedAutoRagItem,
    },
};
use contracts::{
    auto_rag::{AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, BucketAutoIndexJobRecord},
    events::CloudEvent,
};
use model::{DatasetId, Error, Result, io};
use parking_lot::Mutex;
use std::sync::{Arc, atomic::Ordering};
use table::auto_rag::{AutoRagProcessOutcome, PolicyRevisionSuperseded};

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
        let _guard = self.process_lock.lock();
        match self.process_item_locked(&mut item) {
            Ok(()) => {
                self.processed_events_total.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => {
                self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                Err(err)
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
            pending: None,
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
    /// then release `process_lock` before advancing one bounded repair turn.
    pub fn step_once(&self, limit: usize) -> Result<usize> {
        let (recovered, processed) = {
            let _guard = self.process_lock.lock();
            let count = self.queue.lock().len().min(limit.max(1));
            // Recovery gates the head event. A blocked pass leaves it queued just like
            // a failed policy read, while idle recovery has no event to charge.
            let recovered = self
                .zero_egress_worker()
                .recover_publications(limit.clamp(1, 16))
                .inspect_err(|_| {
                    if count > 0 {
                        self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                    }
                })?;
            let mut processed = 0;
            while processed < count {
                // Keep the head in the queue until it completes, including in the capacity
                // check. Producers can append while the worker performs I/O.
                let Some(item) = self.queue.lock().front().cloned() else {
                    break;
                };
                if let Err(err) = self.process_item_locked(&mut item.lock()) {
                    self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
                self.queue.lock().pop_front();
                self.processed_events_total.fetch_add(1, Ordering::Relaxed);
                processed += 1;
            }
            (recovered, processed)
        };
        let job_work = {
            let _guard = self.process_lock.lock();
            self.step_bucket_jobs_locked(DEFAULT_BACKFILL_PAGE_LIMIT)?
                .into_count()
        };
        Ok(processed.saturating_add(job_work).saturating_add(recovered))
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

    fn process_item_locked(&self, item: &mut QueuedAutoRagItem) -> Result<()> {
        io::with_class(io::Class::Background, || {
            let event = &mut item.event;
            let pending = match &mut item.pending {
                Some(pending) => pending,
                slot @ None => {
                    let mut pending = PendingPolicies::default();
                    for policy in self.zero_egress_worker().list_policies()? {
                        if policy.matches_object(&event.bucket, &event.object_key) {
                            pending.max_object_bytes =
                                pending.max_object_bytes.max(policy.max_object_bytes);
                            pending.ids.push_back(policy.policy_id);
                        }
                    }
                    slot.insert(pending)
                }
            };
            let mut read_error = None;
            let authority = self.zero_egress_worker().has_source();
            if !authority
                && event.kind == AutoRagEventKind::Put
                && event.payload.is_none()
                && !pending.ids.is_empty()
                && let Some(reader) = self.reader.load().as_deref()
            {
                match reader.read_object(
                    &event.bucket,
                    &event.object_key,
                    item.dataset_hint,
                    pending.max_object_bytes,
                ) {
                    Ok(bytes) => event.payload = bytes,
                    Err(error) => read_error = Some(error),
                }
            }

            while let Some(policy_id) = pending.ids.front() {
                if let Some(outcome) = self.process_policy_event_locked(
                    policy_id,
                    event,
                    item.dataset_hint,
                    read_error.as_ref(),
                )? && !outcome.succeeded
                {
                    self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                }
                // A retry only visits unfinished policies. Failed outcomes are durably in DLQ.
                pending.ids.pop_front();
            }
            Ok(())
        })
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
                self.finish_initial_create(&policy, &intent)?;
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
                .map(|job| self.serving_policy(&policy, job))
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
    fn serving_policy(
        &self,
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
    ) -> Result<AutoRagPolicy> {
        let schema = self.catalog_port().get_table_by_id(job.active_table_id)?;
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
        serving.provider_id = None;
        serving.provider_dims = None;
        if serving.provider_fingerprint() == job.active_provider_fingerprint {
            return Ok(serving);
        }
        for spec in self.providers_for(self.provider_account(policy)?)? {
            serving.provider_id = Some(spec.provider_id);
            serving.provider_dims = Some(spec.dims);
            if serving.provider_fingerprint() == job.active_provider_fingerprint {
                return Ok(serving);
            }
        }
        Err(Error::conflict("serving generation provider unavailable"))
    }
}
