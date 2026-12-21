#![forbid(unsafe_code)]
//! Streaming key-ordered bucket reconciliation (`ReconcileBucketAutoIndex`).
//!
//! Compares key-ordered bucket listings `(key, etag)` against key-ordered indexed document
//! metadata `\x82rag_doc/<policy_id>/g<gen>/<key>` in bounded pages: enqueues/indexes missing
//! or stale documents and deletes orphaned documents whose S3 objects were removed.

use super::{backfill::BucketBinding, reader::AutoRagListedObject, runtime::AutoRagRuntime};
use contracts::{
    auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent, ReconcileBucketAutoIndexResp,
        bucket_auto_index_policy_id,
    },
    validation::validate_bucket_name,
};
use model::{Error, Result, io, time::now_ms};
use std::{cmp::Ordering, collections::VecDeque, sync::Arc};

const RECONCILE_PAGE_SIZE: usize = contracts::MAX_OBJECT_BATCH;

enum ReconcileDisposition {
    NoWork,
    Failed,
    IndexedDoc,
    DeletedOrphan,
}

impl AutoRagRuntime {
    /// On-demand reconciliation comparing bucket objects `(key, etag)` against indexed documents.
    pub fn reconcile_bucket_auto_index(
        &self,
        bucket: &str,
    ) -> Result<ReconcileBucketAutoIndexResp> {
        validate_bucket_name(bucket)?;
        let _guard = self.process_lock.lock();
        io::with_class(io::Class::Background, || {
            self.reconcile_bucket_locked(bucket)
        })
    }

    pub(super) fn reconcile_bucket_locked(
        &self,
        bucket: &str,
    ) -> Result<ReconcileBucketAutoIndexResp> {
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
        let reader = Arc::clone(reader_arc.as_ref());
        let worker = self.worker_for_policy(&policy, expected_epoch)?;
        let active_gen = job.active_generation;
        let active_table_id = job.active_table_id;
        let mut bucket_cursor: Option<String> = None;
        let mut bucket_eof = false;
        let mut bucket_buf: VecDeque<AutoRagListedObject> = VecDeque::new();

        let mut idx_cursor: Option<String> = None;
        let mut idx_eof = false;
        let mut idx_buf: VecDeque<(String, Option<String>)> = VecDeque::new();

        let mut enqueued_missing_or_stale = 0u64;
        let mut deleted_orphans = 0u64;

        loop {
            while bucket_buf.is_empty() && !bucket_eof {
                let (page, next) = reader.list_objects(
                    bucket,
                    "",
                    bucket_cursor.as_deref(),
                    RECONCILE_PAGE_SIZE,
                )?;
                let last_key = page.last().map(|o| o.key.clone());
                let page_len = page.len();
                for obj in page {
                    if obj.size <= policy.max_object_bytes
                        && policy.matches_object(bucket, &obj.key)
                    {
                        bucket_buf.push_back(obj);
                    }
                }
                if let Some(cursor) =
                    next.or_else(|| (page_len >= RECONCILE_PAGE_SIZE).then_some(last_key?))
                {
                    bucket_cursor = Some(cursor);
                } else {
                    bucket_eof = true;
                }
            }

            if idx_buf.is_empty() && !idx_eof {
                let page = worker.list_indexed_docs_page(
                    &policy_id,
                    active_gen,
                    idx_cursor.as_deref(),
                    RECONCILE_PAGE_SIZE,
                )?;
                if page.len() < RECONCILE_PAGE_SIZE {
                    idx_eof = true;
                }
                if let Some((last_key, _)) = page.last() {
                    idx_cursor = Some(last_key.clone());
                }
                idx_buf.extend(page);
            }

            let ord = match (bucket_buf.front(), idx_buf.front()) {
                (None, None) => break,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(b_obj), Some((i_key, _))) => b_obj.key.as_str().cmp(i_key.as_str()),
            };
            let disposition = match ord {
                Ordering::Less => {
                    let Some(obj) = bucket_buf.pop_front() else {
                        continue;
                    };
                    reconcile_put_object(
                        &policy,
                        &worker,
                        reader.as_ref(),
                        &obj,
                        active_table_id,
                        active_gen,
                    )?
                }
                Ordering::Greater => {
                    let Some((orphan_key, _)) = idx_buf.pop_front() else {
                        continue;
                    };
                    reconcile_delete_orphan(
                        &policy,
                        &worker,
                        &orphan_key,
                        active_table_id,
                        active_gen,
                    )?
                }
                Ordering::Equal => {
                    let (Some(obj), Some((_, i_etag))) =
                        (bucket_buf.pop_front(), idx_buf.pop_front())
                    else {
                        continue;
                    };
                    if worker.has_source() || i_etag.as_deref() != Some(obj.etag.as_str()) {
                        reconcile_put_object(
                            &policy,
                            &worker,
                            reader.as_ref(),
                            &obj,
                            active_table_id,
                            active_gen,
                        )?
                    } else {
                        ReconcileDisposition::NoWork
                    }
                }
            };
            match disposition {
                ReconcileDisposition::IndexedDoc => {
                    enqueued_missing_or_stale = enqueued_missing_or_stale.saturating_add(1);
                }
                ReconcileDisposition::DeletedOrphan => {
                    deleted_orphans = deleted_orphans.saturating_add(1);
                }
                ReconcileDisposition::NoWork | ReconcileDisposition::Failed => {}
            }
        }

        let reconciled_at_ms = now_ms();
        job.last_reconciled_ms = Some(reconciled_at_ms);
        job.updated_at_ms = reconciled_at_ms;
        self.zero_egress_worker().put_bucket_job(&job)?;

        Ok(ReconcileBucketAutoIndexResp {
            bucket: bucket.to_owned(),
            policy_id,
            generation: active_gen,
            enqueued_missing_or_stale,
            deleted_orphans,
            reconciled_at_ms,
        })
    }
}

fn reconcile_put_object(
    policy: &contracts::auto_rag::AutoRagPolicy,
    worker: &table::auto_rag::AutoRagWorker,
    reader: &dyn super::reader::AutoRagObjectReader,
    obj: &AutoRagListedObject,
    table_id: contracts::table::TableId,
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
    policy: &contracts::auto_rag::AutoRagPolicy,
    worker: &table::auto_rag::AutoRagWorker,
    object_key: &str,
    table_id: contracts::table::TableId,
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
    process_and_classify(policy, worker, &evt, table_id, generation)
}

fn process_and_classify(
    policy: &contracts::auto_rag::AutoRagPolicy,
    worker: &table::auto_rag::AutoRagWorker,
    evt: &AutoRagObjectEvent,
    table_id: contracts::table::TableId,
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
