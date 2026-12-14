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
        auto_index_unsupported_topology, bucket_auto_index_policy_id,
    },
    table::TableName,
    validation::validate_bucket_name,
};
use model::{Error, Result, io, time::now_ms};
use std::{
    cmp::Ordering, collections::VecDeque, sync::Arc, sync::atomic::Ordering as AtomicOrdering,
};

const RECONCILE_PAGE_SIZE: usize = 256;

impl AutoRagRuntime {
    /// On-demand reconciliation comparing bucket objects `(key, etag)` against indexed documents.
    pub fn reconcile_bucket_auto_index(
        &self,
        bucket: &str,
    ) -> Result<ReconcileBucketAutoIndexResp> {
        if self.enrolled {
            return Err(auto_index_unsupported_topology());
        }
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
            let mut epoch = self.policy_gate.write();
            let mut policy = self.get_policy(&policy_id)?.ok_or(Error::NotFound)?;
            if policy.source_bucket != bucket {
                return Err(Error::NotFound);
            }
            if !policy.enabled {
                return Err(Error::conflict(
                    "cannot reconcile a disabled bucket auto-index",
                ));
            }
            let worker = self.zero_egress_worker();
            let job = match worker.get_bucket_job(bucket)? {
                Some(job) => job,
                None => {
                    self.check_unshared_bucket_table(&policy_id, &policy.target_table)?;
                    let name = TableName::parse(&policy.target_table)?;
                    let schema = self.catalog_port().get_table_by_name(&name)?;
                    let observed = policy;
                    policy = self.trusted_legacy_policy(&observed, None)?;
                    if let Some(binding) = &observed.binding {
                        policy.binding = Some(binding.next_revision()?);
                    }
                    let job = self.adopt_legacy_bucket_job(&policy, &schema)?;
                    worker.put_bucket_policy_and_job(&policy, &job, Some(&observed))?;
                    *epoch = epoch.saturating_add(1);
                    self.policy_epoch.store(*epoch, AtomicOrdering::Release);
                    job
                }
            };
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
        if active_gen == 0 {
            worker.seed_legacy_bucket_doc_metadata(&policy)?;
        }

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

            match (bucket_buf.front(), idx_buf.front()) {
                (None, None) => break,
                (Some(_), None) => {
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
                    )?;
                    enqueued_missing_or_stale = enqueued_missing_or_stale.saturating_add(1);
                }
                (None, Some(_)) => {
                    let Some((orphan_key, _)) = idx_buf.pop_front() else {
                        continue;
                    };
                    reconcile_delete_orphan(
                        &policy,
                        &worker,
                        &orphan_key,
                        active_table_id,
                        active_gen,
                    )?;
                    deleted_orphans = deleted_orphans.saturating_add(1);
                }
                (Some(b_obj), Some((i_key, i_etag))) => {
                    match b_obj.key.as_str().cmp(i_key.as_str()) {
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
                            )?;
                            enqueued_missing_or_stale = enqueued_missing_or_stale.saturating_add(1);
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
                            )?;
                            deleted_orphans = deleted_orphans.saturating_add(1);
                        }
                        Ordering::Equal => {
                            let stale = i_etag.as_deref() != Some(b_obj.etag.as_str());
                            let Some(obj) = bucket_buf.pop_front() else {
                                continue;
                            };
                            idx_buf.pop_front();
                            if stale {
                                reconcile_put_object(
                                    &policy,
                                    &worker,
                                    reader.as_ref(),
                                    &obj,
                                    active_table_id,
                                    active_gen,
                                )?;
                                enqueued_missing_or_stale =
                                    enqueued_missing_or_stale.saturating_add(1);
                            }
                        }
                    }
                }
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
) -> Result<()> {
    let ts = now_ms();
    let payload = match reader.read_object(
        &policy.source_bucket,
        &obj.key,
        None,
        policy.max_object_bytes,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) | Err(Error::NotFound) => return Ok(()),
        Err(err) => {
            let evt = AutoRagObjectEvent {
                event_id: super::runtime::synthetic_event_id()?,
                kind: AutoRagEventKind::Put,
                bucket: policy.source_bucket.clone(),
                object_key: obj.key.clone(),
                etag: Some(obj.etag.clone()),
                content_type: obj.content_type.clone(),
                timestamp_ms: ts,
                payload: None,
                source_chunks: None,
            };
            let _ = worker.record_policy_failure(policy, &evt, &err);
            return Ok(());
        }
    };
    let evt = AutoRagObjectEvent {
        event_id: super::runtime::synthetic_event_id()?,
        kind: AutoRagEventKind::Put,
        bucket: policy.source_bucket.clone(),
        object_key: obj.key.clone(),
        etag: Some(obj.etag.clone()),
        content_type: obj.content_type.clone(),
        timestamp_ms: ts,
        payload: Some(payload),
        source_chunks: None,
    };
    let _ = worker.process_event_for_generation(policy, &evt, Some(table_id), generation, true)?;
    Ok(())
}

fn reconcile_delete_orphan(
    policy: &contracts::auto_rag::AutoRagPolicy,
    worker: &table::auto_rag::AutoRagWorker,
    object_key: &str,
    table_id: contracts::table::TableId,
    generation: u64,
) -> Result<()> {
    let ts = now_ms();
    let evt = AutoRagObjectEvent {
        event_id: super::runtime::synthetic_event_id()?,
        kind: AutoRagEventKind::Delete,
        bucket: policy.source_bucket.clone(),
        object_key: object_key.to_owned(),
        etag: None,
        content_type: None,
        timestamp_ms: ts,
        payload: None,
        source_chunks: None,
    };
    let _ = worker.process_event_for_generation(policy, &evt, Some(table_id), generation, true)?;
    Ok(())
}
