//! DLQ `StartMessageMoveTask`, `CancelMessageMoveTask`, and `ListMessageMoveTasks` implementation
//! backed by `_gamja.sqs.move_tasks`.

use super::SqsEngine;
use crate::{catalog::QueueRecord, cell::QueueRuntime};
use contracts::sqs::{
    CancelMessageMoveTaskReq, CancelMessageMoveTaskResp, ClaimMessageByCursorReq,
    ClaimMessageByCursorResp, ListMessageMoveTasksReq, ListMessageMoveTasksResp,
    MAX_VISIBILITY_TIMEOUT_SECS, MessageMoveTaskInfo, ReceiveMessageReq, SqsError, SqsErrorCode,
    SqsMessage, SqsResult, StartMessageMoveTaskReq, StartMessageMoveTaskResp, canonical_queue_arn,
    is_system_queue, queue_aws_arn, wire_queue_arn,
};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, hash_map::Entry},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

const DEFAULT_MOVE_CLAIM_TIMEOUT_SECS: u32 = 30;

#[derive(Default)]
pub(crate) struct MoveCancel {
    // Serialize status and count writes for this handle only, off the async workers.
    latest: Mutex<MessageMoveTaskInfo>,
    cancelled: AtomicBool,
    pub(crate) wake: Notify,
}

struct MoveOwner {
    engine: Arc<SqsEngine>,
    source: String,
    cancel: Arc<MoveCancel>,
}

impl Drop for MoveOwner {
    fn drop(&mut self) {
        let mut active = self.engine.active_move_cancels.lock();
        if active
            .get(&self.source)
            .is_some_and(|owner| Arc::ptr_eq(owner, &self.cancel))
        {
            active.remove(&self.source);
        }
    }
}

impl MoveCancel {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

fn move_receive_req(source: &QueueRecord, max: u32, visibility_timeout: u32) -> ReceiveMessageReq {
    ReceiveMessageReq {
        queue_url: source.queue_url.clone(),
        attribute_names: vec!["All".into()],
        message_system_attribute_names: vec!["All".into()],
        message_attribute_names: vec!["All".into()],
        max_number_of_messages: Some(max),
        // Durable recovery deadline if a process stops during handoff.
        visibility_timeout: Some(visibility_timeout),
        wait_time_seconds: Some(0),
        receive_request_attempt_id: None,
    }
}

impl SqsEngine {
    pub(crate) fn claim_by_cursor_impl(
        &self,
        req: &ClaimMessageByCursorReq,
    ) -> SqsResult<ClaimMessageByCursorResp> {
        let vis_timeout = req
            .visibility_timeout
            .unwrap_or(DEFAULT_MOVE_CLAIM_TIMEOUT_SECS);
        if vis_timeout == 0 || vis_timeout > MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_param(format!(
                "VisibilityTimeout must be between 1 and {MAX_VISIBILITY_TIMEOUT_SECS}"
            )));
        }
        let (source, rt) = self.resolve_queue(&req.queue_url)?;
        let mut claimed = rt.receive_for_move(
            &source,
            &move_receive_req(&source, 1, vis_timeout),
            Some(req),
        )?;
        Ok(ClaimMessageByCursorResp {
            message: claimed.pop(),
        })
    }

    pub(super) fn redrive_to_dlq(
        &self,
        source: &QueueRecord,
        source_rt: &QueueRuntime,
        dlq_arn: &str,
        cand: crate::cell::ExpiredDlqCandidate,
    ) -> SqsResult<()> {
        let res = (|| {
            let (dlq, dlq_rt) = self.resolve_queue_by_arn(dlq_arn)?;
            if !dlq.allows_redrive_from(&source.queue_arn) {
                return Err(SqsError::access_denied(
                    "DLQ RedriveAllowPolicy denies source",
                ));
            }
            let Some(body) = source_rt.load_dlq_payload(&cand)? else {
                return Ok(());
            };
            let source_arn =
                queue_aws_arn(&self.config.region, &source.namespace, &source.queue_name);
            let mut sys_attrs = cand.record.message_system_attributes.clone();
            sys_attrs.insert(
                "DeadLetterSourceArn".to_owned(),
                contracts::sqs::SqsMessageAttributeValue {
                    data_type: "String".to_owned(),
                    string_value: Some(source_arn),
                    ..Default::default()
                },
            );
            // The DLQ message has its own receive lifecycle; keep the source attempt
            // timestamps separately, without changing its body or the destination counters.
            if is_system_queue(&source.namespace, &source.queue_name) {
                contracts::sqs::DlqSourceExecutionMetadata {
                    sent_ms: cand.record.sent_ts_ms,
                    attempts: cand.record.execution.map_or(0, |a| a.ordinal),
                    first_ms: cand.record.execution.map(|a| a.first_ms),
                    last_ms: cand.record.execution.map(|a| a.last_ms),
                }
                .insert_system_attributes(&mut sys_attrs);
            }
            dlq_rt.send_message(
                &dlq,
                crate::cell::SendMessageInput {
                    message_body: &body,
                    delay_seconds: Some(0),
                    message_attributes: &cand.record.message_attributes,
                    message_system_attributes: &sys_attrs,
                    message_deduplication_id: cand.record.dedup_id.as_deref(),
                    message_group_id: cand.record.group_id.as_deref(),
                },
            )?;
            source_rt.remove_after_dlq_move(source, &cand)
        })();
        if res.is_err() {
            source_rt.abort_dlq_move(source, &cand);
        }
        res
    }

    pub(crate) fn start_move_task_impl(
        self: &Arc<Self>,
        req: &StartMessageMoveTaskReq,
    ) -> SqsResult<StartMessageMoveTaskResp> {
        // Move tasks are keyed and stored by canonical `arn:gamja:sqs:` ARNs.
        let source_arn = canonical_queue_arn(&req.source_arn)?;
        let destination_arn = req
            .destination_arn
            .as_deref()
            .map(canonical_queue_arn)
            .transpose()?;
        let (source_queue, source_rt) = self.resolve_queue_by_arn(&source_arn)?;
        if let Some(dest_arn) = destination_arn.as_deref() {
            // Admission only needs an active catalog entry. Resolve the runtime
            // in resolve_destination once we actually own a source claim.
            self.catalog.get_queue_by_arn(dest_arn)?;
        }

        if let Some(rate) = req.max_number_of_messages_per_second
            && rate == 0
        {
            return Err(SqsError::invalid_param(
                "MaxNumberOfMessagesPerSecond must be >= 1",
            ));
        }

        let owner = {
            let mut active = self.active_move_cancels.lock();
            let Entry::Vacant(slot) = active.entry(source_arn.clone()) else {
                return Err(move_in_progress());
            };
            MoveOwner {
                engine: self.clone(),
                source: source_arn.clone(),
                cancel: slot.insert(Arc::default()).clone(),
            }
        };
        let history = self.catalog.list_move_tasks(&source_arn, Some(10))?;
        if history.iter().any(|task| task.status == "RUNNING") {
            return Err(move_in_progress());
        }
        // Handles sort newest first. Advance the key even on a stalled or rewound clock.
        let started_ts = self.clock.now_ms();
        let mut sequence = started_ts;
        if let Some(handle) = history.first().and_then(|t| t.task_handle.as_deref()) {
            let next = handle
                .strip_prefix("gmj-move-")
                .and_then(|s| s.split_once('-'))
                .and_then(|(id, _)| u64::from_str_radix(id, 16).ok())
                .and_then(|id| id.checked_add(1))
                .ok_or_else(|| SqsError::internal("Invalid or exhausted move task sequence"))?;
            sequence = sequence.max(next);
        }
        let task_id = format!("{sequence:016x}");
        let mut h = Sha256::new();
        h.update(source_arn.as_bytes());
        h.update(task_id.as_bytes());
        let handle = format!(
            "gmj-move-{task_id}-{}",
            model::hex::encode(&h.finalize()[..16])
        );

        let (ready, _, _) = source_rt.approximate_counts();
        let info = MessageMoveTaskInfo {
            task_handle: Some(handle.clone()),
            status: "RUNNING".to_owned(),
            source_arn,
            destination_arn,
            max_number_of_messages_per_second: req.max_number_of_messages_per_second,
            approximate_number_of_messages_moved: 0,
            approximate_number_of_messages_to_move: Some(ready as u64),
            failure_reason: None,
            started_timestamp: started_ts,
        };
        {
            let mut latest = owner.cancel.latest.lock();
            self.catalog.put_move_task(&task_id, &info)?;
            *latest = info.clone();
        }
        tokio::spawn(run_move_task(owner, task_id, info, source_queue, source_rt));
        Ok(StartMessageMoveTaskResp {
            task_handle: handle,
        })
    }

    pub(crate) fn cancel_move_task_impl(
        &self,
        req: &CancelMessageMoveTaskReq,
    ) -> SqsResult<CancelMessageMoveTaskResp> {
        let lookup = || {
            self.catalog
                .get_move_task_by_handle(&req.task_handle)?
                .ok_or_else(|| SqsError::invalid_param("Invalid TaskHandle"))
        };
        let (task_id, info) = lookup()?;
        let response = |task: &MessageMoveTaskInfo| {
            Ok(CancelMessageMoveTaskResp {
                approximate_number_of_messages_moved: task.approximate_number_of_messages_moved,
            })
        };
        if info.status != "RUNNING" {
            return response(&info);
        }
        let owner = self
            .active_move_cancels
            .lock()
            .get(&info.source_arn)
            .cloned();
        if let Some(owner) = owner {
            let mut latest = owner.latest.lock();
            if latest.task_handle == info.task_handle {
                if latest.status == "RUNNING" {
                    let mut cancelling = latest.clone();
                    cancelling.status = "CANCELLING".to_owned();
                    self.catalog.put_move_task(&task_id, &cancelling)?;
                    *latest = cancelling;
                    owner.cancel();
                }
                return response(&latest);
            }
        }
        // The owner may have finished and released its slot during the lookup.
        response(&lookup()?.1)
    }

    pub(crate) fn list_move_tasks_impl(
        &self,
        req: &ListMessageMoveTasksReq,
    ) -> SqsResult<ListMessageMoveTasksResp> {
        let source_arn = canonical_queue_arn(&req.source_arn)?;
        self.catalog.get_queue_by_arn(&source_arn)?;
        let mut results = self.catalog.list_move_tasks(&source_arn, req.max_results)?;
        // AWS SQS wire response: render stored canonical ARNs as `arn:aws:sqs:`.
        for task in &mut results {
            task.source_arn = wire_queue_arn(&task.source_arn)?;
            if let Some(dest) = task.destination_arn.as_mut() {
                *dest = wire_queue_arn(dest)?;
            }
        }
        Ok(ListMessageMoveTasksResp { results })
    }
}

fn move_in_progress() -> SqsError {
    SqsError::invalid_param("A message move task is already running for this SourceArn.")
}

async fn run_move_task(
    owner: MoveOwner,
    task_id: String,
    mut info: MessageMoveTaskInfo,
    source_queue: QueueRecord,
    source_rt: Arc<QueueRuntime>,
) {
    if let Err(err) = execute_move_loop(&owner, &task_id, &mut info, source_queue, source_rt).await
    {
        info.status = "FAILED".to_owned();
        info.failure_reason = Some(err.message);
        let _ = persist_move_task(&owner, &task_id, &info).await;
    }
}

async fn persist_move_task(
    owner: &MoveOwner,
    task_id: &str,
    info: &MessageMoveTaskInfo,
) -> SqsResult<()> {
    let cancel = owner.cancel.clone();
    owner
        .engine
        .storage_operation(
            (task_id.to_owned(), info.clone()),
            move |engine, (id, mut info)| {
                let mut latest = cancel.latest.lock();
                if info.status == "RUNNING" && latest.status == "CANCELLING" {
                    info.status = latest.status.clone();
                }
                engine.catalog.put_move_task(&id, &info)?;
                *latest = info;
                Ok(())
            },
        )
        .await
}

struct MoveSource {
    queue: QueueRecord,
    runtime: Arc<QueueRuntime>,
    destination: Option<String>,
    fallback_sources: Vec<String>,
}

async fn execute_move_loop(
    owner: &MoveOwner,
    task_id: &str,
    info: &mut MessageMoveTaskInfo,
    source_queue: QueueRecord,
    source_rt: Arc<QueueRuntime>,
) -> SqsResult<()> {
    let (engine, cancel) = (&owner.engine, &owner.cancel);
    let fallback_sources = if info.destination_arn.is_none() {
        engine
            .storage_operation(source_queue.queue_arn.clone(), |engine, arn| {
                Ok(engine
                    .catalog
                    .list_dlq_source_queues(&arn, None, Some(2))?
                    .0)
            })
            .await?
    } else {
        Vec::new()
    };
    let source = Arc::new(MoveSource {
        queue: source_queue,
        runtime: Arc::clone(&source_rt),
        destination: info.destination_arn.clone(),
        fallback_sources,
    });
    let mut stop_rx = engine.stop_tx.subscribe();
    let per_sec = info.max_number_of_messages_per_second;

    loop {
        let cancel_notified = cancel.wake.notified();
        tokio::pin!(cancel_notified);
        cancel_notified.as_mut().enable();
        if cancel.is_cancelled() || *stop_rx.borrow() {
            info.status = "CANCELLED".to_owned();
            return persist_move_task(owner, task_id, info).await;
        }

        let waiter_notified = source_rt.waiters.notified();
        tokio::pin!(waiter_notified);
        waiter_notified.as_mut().enable();
        let claim_epoch = source_rt.move_claim_epoch();

        let batch_max = per_sec.map_or(10, |r| r.clamp(1, 10));
        // Keep claims, transfers and failure cleanup in one blocking job.
        let (moved_in_batch, result) = engine
            .storage_operation(Arc::clone(&source), move |engine, source| {
                let mut moved = 0;
                let result = move_batch(engine, &source, batch_max, &mut moved);
                Ok((moved, result))
            })
            .await?;
        info.approximate_number_of_messages_moved = info
            .approximate_number_of_messages_moved
            .saturating_add(moved_in_batch);
        result?;

        if moved_in_batch == 0 {
            if source_rt.has_active_move_claims() {
                tokio::select! {
                    () = &mut waiter_notified => {}
                    () = &mut cancel_notified => {}
                    _ = stop_rx.changed() => {}
                }
                continue;
            }
            if source_rt.move_claim_epoch() != claim_epoch {
                continue;
            }
            info.status = "COMPLETED".to_owned();
            return persist_move_task(owner, task_id, info).await;
        }

        persist_move_task(owner, task_id, info).await?;

        if let Some(rate) = per_sec {
            let delay_ms = ((moved_in_batch.saturating_mul(1000)) / u64::from(rate)).max(10);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                () = &mut cancel_notified => {}
                _ = stop_rx.changed() => {}
            }
        } else {
            tokio::task::yield_now().await;
        }
    }
}

fn move_batch(
    engine: &SqsEngine,
    source: &MoveSource,
    batch_max: u32,
    moved: &mut u64,
) -> SqsResult<()> {
    let source_queue = &source.queue;
    let source_rt = &source.runtime;
    let msgs = source_rt.receive_for_move(
        source_queue,
        &move_receive_req(source_queue, batch_max, DEFAULT_MOVE_CLAIM_TIMEOUT_SECS),
        None,
    )?;

    let mut pending = msgs.into_iter();
    while let Some(msg) = pending.next() {
        let result = resolve_destination(
            engine,
            source_queue,
            source.destination.as_deref(),
            &msg,
            &source.fallback_sources,
        )
        .and_then(|(dest_queue, dest_rt)| {
            transfer_claimed(source_rt, source_queue, &dest_rt, &dest_queue, &msg)
        });
        if let Err(err) = result {
            // All reservations have no active expiry timer, so release the unprocessed
            // claims explicitly on every failure path.
            let _ = source_rt.release_move_receipt(source_queue, &msg.receipt_handle, false);
            for remaining in pending {
                let _ =
                    source_rt.release_move_receipt(source_queue, &remaining.receipt_handle, false);
            }
            return Err(err);
        }
        *moved += 1;
    }
    Ok(())
}

fn transfer_claimed(
    source_rt: &crate::cell::QueueRuntime,
    source: &QueueRecord,
    dest_rt: &crate::cell::QueueRuntime,
    dest: &QueueRecord,
    msg: &SqsMessage,
) -> SqsResult<()> {
    if source.pk == dest.pk {
        return Err(SqsError::invalid_param(
            "Source and destination must differ",
        ));
    }
    let mut sys_attrs = BTreeMap::new();
    if let Some(trace) = msg.attributes.get("AWSTraceHeader") {
        sys_attrs.insert(
            "AWSTraceHeader".into(),
            contracts::sqs::SqsMessageAttributeValue {
                data_type: "String".into(),
                string_value: Some(trace.clone()),
                ..Default::default()
            },
        );
    }
    let transfer_id = contracts::sqs::redrive_transfer_dedup_id(&source.pk, &msg.message_id);
    dest_rt.send_message_by_id(
        dest,
        crate::cell::SendMessageInput {
            message_body: &msg.body,
            delay_seconds: Some(0),
            message_attributes: &msg.message_attributes,
            message_system_attributes: &sys_attrs,
            message_deduplication_id: msg
                .attributes
                .get("MessageDeduplicationId")
                .map(String::as_str),
            message_group_id: msg.attributes.get("MessageGroupId").map(String::as_str),
        },
        &transfer_id,
    )?;
    source_rt.complete_move_receipt(source, &msg.receipt_handle)
}

fn resolve_destination(
    engine: &SqsEngine,
    source_queue: &QueueRecord,
    explicit_dest: Option<&str>,
    msg: &SqsMessage,
    fallback_sources: &[String],
) -> SqsResult<(QueueRecord, Arc<crate::cell::QueueRuntime>)> {
    let (dest_queue, dest_rt) = if let Some(arn) = explicit_dest {
        engine.resolve_queue_by_arn(arn)?
    } else if let Some(src_arn) = msg.attributes.get("DeadLetterSourceArn") {
        engine.resolve_queue_by_arn(src_arn)?
    } else if let Some(url) = fallback_sources.first() {
        engine.resolve_queue(url)?
    } else {
        return Err(SqsError::invalid_param(
            "Unable to determine destination queue for DLQ message move task",
        ));
    };
    if !is_system_queue(&source_queue.namespace, &source_queue.queue_name)
        && is_system_queue(&dest_queue.namespace, &dest_queue.queue_name)
    {
        return Err(SqsError::new(
            SqsErrorCode::AccessDenied,
            "Tenant message move tasks cannot target internal system queues",
        ));
    }
    Ok((dest_queue, dest_rt))
}
