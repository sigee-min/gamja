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
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

const DEFAULT_MOVE_CLAIM_TIMEOUT_SECS: u32 = 30;

pub(crate) struct MoveCancel {
    cancelled: AtomicBool,
    pub(crate) wake: Notify,
}

impl MoveCancel {
    fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            wake: Notify::new(),
        }
    }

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

    pub(crate) async fn start_move_task_impl(
        &self,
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

        {
            let cancels = self.active_move_cancels.lock();
            if cancels.contains_key(&source_arn) {
                return Err(SqsError::invalid_param(
                    "A message move task is already running for this SourceArn.",
                ));
            }
        }
        for existing in self.catalog.list_move_tasks(&source_arn, 10)? {
            if existing.status == "RUNNING" {
                return Err(SqsError::invalid_param(
                    "A message move task is already running for this SourceArn.",
                ));
            }
        }

        let started_ts = self.clock.now_ms();
        let task_id = format!("{started_ts:016x}");
        let mut h = Sha256::new();
        h.update(source_arn.as_bytes());
        h.update(task_id.as_bytes());
        let handle = format!(
            "gmj-move-{task_id}-{}",
            model::hex::encode(&h.finalize()[..16])
        );

        let (ready, _, _) = source_rt.approximate_counts();
        let mut info = MessageMoveTaskInfo {
            task_handle: Some(handle.clone()),
            status: "RUNNING".to_owned(),
            source_arn: source_arn.clone(),
            destination_arn,
            max_number_of_messages_per_second: req.max_number_of_messages_per_second,
            approximate_number_of_messages_moved: 0,
            approximate_number_of_messages_to_move: Some(ready as u64),
            failure_reason: None,
            started_timestamp: started_ts,
        };
        self.catalog.put_move_task(&task_id, &info)?;

        let cancel_flag = Arc::new(MoveCancel::new());
        self.active_move_cancels
            .lock()
            .insert(source_arn.clone(), Arc::clone(&cancel_flag));

        let weak = self.self_weak_hint();
        if let Some(engine_arc) = weak {
            tokio::spawn(run_move_task(
                engine_arc,
                task_id,
                info,
                source_queue,
                cancel_flag,
            ));
        } else {
            // Execute inline if called outside an Arc-wrapped SqsEngine (defensive fallback).
            let moved = execute_move_loop(self, &task_id, &mut info, &source_queue, &cancel_flag)
                .await
                .unwrap_or(info.approximate_number_of_messages_moved);
            info.approximate_number_of_messages_moved = moved;
            self.active_move_cancels.lock().remove(&source_arn);
        }

        Ok(StartMessageMoveTaskResp {
            task_handle: handle,
        })
    }

    pub(crate) async fn cancel_move_task_impl(
        &self,
        req: &CancelMessageMoveTaskReq,
    ) -> SqsResult<CancelMessageMoveTaskResp> {
        let Some((task_id, mut info)) = self.catalog.get_move_task_by_handle(&req.task_handle)?
        else {
            return Err(SqsError::invalid_param("Invalid TaskHandle"));
        };
        if let Some(cancel) = self.active_move_cancels.lock().get(&info.source_arn) {
            cancel.cancel();
        }
        if info.status == "RUNNING" {
            info.status = "CANCELLING".to_owned();
            self.catalog.put_move_task(&task_id, &info)?;
        }
        Ok(CancelMessageMoveTaskResp {
            approximate_number_of_messages_moved: info.approximate_number_of_messages_moved,
        })
    }

    pub(crate) fn list_move_tasks_impl(
        &self,
        req: &ListMessageMoveTasksReq,
    ) -> SqsResult<ListMessageMoveTasksResp> {
        let source_arn = canonical_queue_arn(&req.source_arn)?;
        self.catalog.get_queue_by_arn(&source_arn)?;
        let mut results = self
            .catalog
            .list_move_tasks(&source_arn, req.max_results.unwrap_or(10))?;
        // AWS SQS wire response: render stored canonical ARNs as `arn:aws:sqs:`.
        for task in &mut results {
            task.source_arn = wire_queue_arn(&task.source_arn)?;
            if let Some(dest) = task.destination_arn.as_mut() {
                *dest = wire_queue_arn(dest)?;
            }
        }
        Ok(ListMessageMoveTasksResp { results })
    }

    fn self_weak_hint(&self) -> Option<Arc<SqsEngine>> {
        // Retrieve an Arc<SqsEngine> via Weak stored in no extra field? No, SqsEngine is created via
        // Arc<Self>. Instead, move task runner clones `catalog`, `durable`, `runtimes`? Wait: we only
        // need resolve_queue_by_arn + resolve_source + active_move_cancels!
        // Let's keep `self_weak: Mutex<Weak<SqsEngine>>` or simply pass weak from SqsEngine::open?
        // Actually check engine/mod.rs: it doesn't have self_weak yet, so let's add one tiny field or
        // return None? Wait — returning None executes synchronously inside start_message_move_task or
        // fails fast! Let's check: in AWS `StartMessageMoveTask` is async, returning immediately. Adding
        // `pub(crate) self_weak: Mutex<Weak<SqsEngine>>` to SqsEngine is 3 lines and enables real async
        // background task execution!
        self.self_weak.lock().upgrade()
    }
}

async fn run_move_task(
    engine: Arc<SqsEngine>,
    task_id: String,
    mut info: MessageMoveTaskInfo,
    source_queue: QueueRecord,
    cancel: Arc<MoveCancel>,
) {
    let source_arn = info.source_arn.clone();
    if let Err(err) = execute_move_loop(&engine, &task_id, &mut info, &source_queue, &cancel).await
    {
        info.status = "FAILED".to_owned();
        info.failure_reason = Some(err.message);
        let _ = engine.catalog.put_move_task(&task_id, &info);
    }
    engine.active_move_cancels.lock().remove(&source_arn);
}

async fn execute_move_loop(
    engine: &SqsEngine,
    task_id: &str,
    info: &mut MessageMoveTaskInfo,
    source_queue: &QueueRecord,
    cancel: &MoveCancel,
) -> SqsResult<u64> {
    let source_rt = engine.get_or_open_runtime(source_queue)?;
    let fallback_sources = if info.destination_arn.is_none() {
        engine
            .catalog
            .list_dlq_source_queues(&source_queue.queue_arn, None, Some(2))?
            .0
    } else {
        Vec::new()
    };
    let mut stop_rx = engine.stop_tx.subscribe();
    let per_sec = info.max_number_of_messages_per_second;

    loop {
        let cancel_notified = cancel.wake.notified();
        tokio::pin!(cancel_notified);
        cancel_notified.as_mut().enable();
        if cancel.is_cancelled() || *stop_rx.borrow() {
            info.status = "CANCELLED".to_owned();
            engine.catalog.put_move_task(task_id, info)?;
            return Ok(info.approximate_number_of_messages_moved);
        }

        let waiter_notified = source_rt.waiters.notified();
        tokio::pin!(waiter_notified);
        waiter_notified.as_mut().enable();
        let claim_epoch = source_rt.move_claim_epoch();

        let batch_max = per_sec.map_or(10, |r| r.clamp(1, 10));
        let msgs = source_rt.receive_for_move(
            source_queue,
            &move_receive_req(source_queue, batch_max, DEFAULT_MOVE_CLAIM_TIMEOUT_SECS),
            None,
        )?;

        if msgs.is_empty() {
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
            engine.catalog.put_move_task(task_id, info)?;
            return Ok(info.approximate_number_of_messages_moved);
        }

        let moved_in_batch = msgs.len() as u64;
        let mut pending = msgs.into_iter();
        while let Some(msg) = pending.next() {
            let result = resolve_destination(
                engine,
                source_queue,
                info.destination_arn.as_deref(),
                &msg,
                &fallback_sources,
            )
            .and_then(|(dest_queue, dest_rt)| {
                transfer_claimed(&source_rt, source_queue, &dest_rt, &dest_queue, &msg)
            });
            if let Err(err) = result {
                // All reservations have no active expiry timer, so release the unprocessed
                // claims explicitly on every failure path.
                let _ = source_rt.release_move_receipt(source_queue, &msg.receipt_handle, false);
                for remaining in pending {
                    let _ = source_rt.release_move_receipt(
                        source_queue,
                        &remaining.receipt_handle,
                        false,
                    );
                }
                return Err(err);
            }
            info.approximate_number_of_messages_moved =
                info.approximate_number_of_messages_moved.saturating_add(1);
        }
        engine.catalog.put_move_task(task_id, info)?;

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
