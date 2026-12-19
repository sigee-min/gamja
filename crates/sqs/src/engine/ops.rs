//! `SqsPort` operation implementations on [`SqsEngine`].

use super::SqsEngine;
use contracts::sqs::{
    AddPermissionReq, BatchResultErrorEntry, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
    ChangeMessageVisibilityBatchResultEntry, ChangeMessageVisibilityReq, ClaimMessageByCursorReq,
    ClaimMessageByCursorResp, CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq,
    DeleteMessageBatchResp, DeleteMessageBatchResultEntry, DeleteMessageReq, DeleteQueueReq,
    GetQueueAttributesReq, GetQueueAttributesResp, GetQueueUrlReq, GetQueueUrlResp,
    ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq,
    ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp,
    MAX_BATCH_ENTRIES, PeekMessagesReq, PeekMessagesResp, PurgeQueueReq, QueueAuthzInfo,
    ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq, SendMessageBatchReq,
    SendMessageBatchResp, SendMessageBatchResultEntry, SendMessageByIdReq, SendMessageReq,
    SendMessageResp, SendRedrivenMessageReq, SetQueueAttributesReq, SqsError, SqsErrorCode,
    SqsFuture, SqsPort, SqsResult, StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq,
    UntagQueueReq, parse_queue_url_parts, redrive_transfer_dedup_id,
    validation::validate_batch_entry_id,
};
use std::collections::HashSet;

fn validate_batch_structure<'a>(ids: impl Iterator<Item = &'a str>, count: usize) -> SqsResult<()> {
    if count == 0 {
        return Err(SqsError::new(
            SqsErrorCode::EmptyBatchRequest,
            "There should be at least one batch entry in the request.",
        ));
    }
    if count > MAX_BATCH_ENTRIES {
        return Err(SqsError::new(
            SqsErrorCode::TooManyEntriesInBatchRequest,
            "Maximum number of entries per request are 10.",
        ));
    }
    let mut seen = HashSet::with_capacity(count);
    for id in ids {
        validate_batch_entry_id(id)?;
        if !seen.insert(id) {
            return Err(SqsError::new(
                SqsErrorCode::BatchEntryIdsNotDistinct,
                "Two or more batch entries in the request have the same Id.",
            ));
        }
    }
    Ok(())
}

fn batch_err(id: &str, err: SqsError) -> BatchResultErrorEntry {
    BatchResultErrorEntry {
        id: id.to_owned(),
        sender_fault: err.code.is_sender_fault(),
        code: err.code.aws_code().to_owned(),
        message: err.message,
    }
}

impl SqsPort for SqsEngine {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        self.storage_operation(req.clone(), |engine, req| {
            engine.validate_redrive_target(&req.attributes)?;
            let ns = if req.namespace.is_empty() {
                "root"
            } else {
                req.namespace.as_str()
            };
            let pk = crate::catalog::SqsCatalog::queue_pk(ns, &req.queue_name);
            let lifecycle = engine.queue_lifecycle_lock(&pk);
            let lc_guard = lifecycle.state.read();
            if matches!(*lc_guard, crate::engine::QueueLifecycle::Deleting(_)) {
                return Err(SqsError::new(
                    contracts::sqs::SqsErrorCode::QueueDeletedRecently,
                    "A queue with this name is currently being deleted",
                ));
            }
            let (resp, _) = engine.catalog.create_queue(&req)?;
            Ok(resp)
        })
    }

    fn delete_queue<'a>(&'a self, req: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            engine.delete_queue_fenced(&req.queue_url)
        })
    }

    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        self.storage_operation(req.clone(), |engine, req| {
            let ns_owned = req
                .queue_owner_aws_account_id
                .as_deref()
                .map(contracts::authz::arn::normalize_account_to_namespace)
                .filter(|s| !s.is_empty());
            let ns = match ns_owned {
                Some(s) => s,
                None if req.namespace.is_empty() => "root",
                None => req.namespace.as_str(),
            };
            let pk = crate::catalog::SqsCatalog::queue_pk(ns, &req.queue_name);
            let queue = engine.catalog.get_queue_by_pk(&pk)?;
            Ok(GetQueueUrlResp {
                queue_url: queue.queue_url,
            })
        })
    }

    fn get_queue_attributes<'a>(
        &'a self,
        req: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        self.storage_operation(req.clone(), |engine, req| {
            engine.drive_wheel_once();
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            Ok(GetQueueAttributesResp {
                generation: queue.generation,
                revision: queue.revision,
                attributes: engine.queue_attributes_map(&queue, &rt, &req.attribute_names)?,
            })
        })
    }

    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            engine.validate_redrive_target(&req.attributes)?;
            let (ns, name) = parse_queue_url_parts(&req.queue_url, "root")?;
            let pk = crate::catalog::SqsCatalog::queue_pk(&ns, &name);
            engine.with_active_queue_lifecycle(&pk, || {
                engine.catalog.set_queue_attributes(&pk, &req.attributes)?;
                Ok(())
            })
        })
    }

    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        self.storage_operation(req.clone(), |engine, req| {
            let ns = if req.namespace.is_empty() {
                "root"
            } else {
                req.namespace.as_str()
            };
            let (queue_urls, next_token) = engine.catalog.list_queues(
                ns,
                req.queue_name_prefix.as_deref(),
                req.next_token.as_deref(),
                req.max_results,
            )?;
            Ok(ListQueuesResp {
                queue_urls,
                next_token,
            })
        })
    }

    fn purge_queue<'a>(&'a self, req: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            let now = engine.clock.now_ms();
            if engine.config.purge_cooldown_secs > 0
                && queue.last_purge_ms > 0
                && now.saturating_sub(queue.last_purge_ms)
                    < engine.config.purge_cooldown_secs.saturating_mul(1000)
            {
                return Err(SqsError::new(
                    SqsErrorCode::PurgeQueueInProgress,
                    "Only one PurgeQueue operation on a queue is allowed every 60 seconds.",
                ));
            }
            engine.with_active_queue_lifecycle(&queue.pk, || {
                rt.purge()?;
                engine.catalog.record_purge(&queue.pk, now)
            })
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            rt.send_message(&queue, crate::cell::SendMessageInput::from_req(&req))
        })
    }

    fn send_message_by_id<'a>(&'a self, req: &'a SendMessageByIdReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.message.queue_url)?;
            // Durable caller IDs share the marker store with redrive transfer IDs.
            let id = format!("send:{}", req.dedup_id);
            rt.send_message_by_id(&queue, &req.message, &id)
        })
    }

    fn send_redriven_message<'a>(&'a self, req: &'a SendRedrivenMessageReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.message.queue_url)?;
            let id = redrive_transfer_dedup_id(&req.source_queue_url, &req.source_message_id);
            rt.send_message_by_id(&queue, &req.message, &id)
        })
    }

    fn send_message_batch<'a>(
        &'a self,
        req: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        self.storage_operation(req.clone(), |engine, req| {
            validate_batch_structure(req.entries.iter().map(|e| e.id.as_str()), req.entries.len())?;
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            let total_bytes = req
                .entries
                .iter()
                .try_fold(0usize, |acc, e| acc.checked_add(e.message_body.len()));
            if total_bytes.is_none_or(|total| total > engine.config.max_message_size_cap) {
                return Err(SqsError::new(
                    SqsErrorCode::BatchRequestTooLong,
                    "Batch requests cannot be longer than maximum allowed bytes.",
                ));
            }
            let mut resp = SendMessageBatchResp::default();
            for entry in &req.entries {
                match rt.send_message(
                    &queue,
                    crate::cell::SendMessageInput::from_batch_entry(entry),
                ) {
                    Ok(ok) => resp.successful.push(SendMessageBatchResultEntry {
                        id: entry.id.clone(),
                        message_id: ok.message_id,
                        md5_of_message_body: ok.md5_of_message_body,
                        md5_of_message_attributes: ok.md5_of_message_attributes,
                        md5_of_message_system_attributes: ok.md5_of_message_system_attributes,
                        sequence_number: ok.sequence_number,
                    }),
                    Err(err) => resp.failed.push(batch_err(&entry.id, err)),
                }
            }
            Ok(resp)
        })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            let messages = self.receive_with_long_poll(req).await?;
            Ok(ReceiveMessageResp { messages })
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            rt.delete_message(&queue, &req.receipt_handle)
        })
    }

    fn delete_message_batch<'a>(
        &'a self,
        req: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        self.storage_operation(req.clone(), |engine, req| {
            validate_batch_structure(req.entries.iter().map(|e| e.id.as_str()), req.entries.len())?;
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            let mut resp = DeleteMessageBatchResp::default();
            for entry in &req.entries {
                match rt.delete_message(&queue, &entry.receipt_handle) {
                    Ok(()) => resp.successful.push(DeleteMessageBatchResultEntry {
                        id: entry.id.clone(),
                    }),
                    Err(err) => resp.failed.push(batch_err(&entry.id, err)),
                }
            }
            Ok(resp)
        })
    }

    fn claim_execution<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, contracts::sqs::ExecutionAdmission> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            if queue.namespace != contracts::sqs::SYSTEM_QUEUE_NAMESPACE
                || queue.queue_name != contracts::sqs::FUNCTION_ASYNC_QUEUE_NAME
            {
                return Err(SqsError::access_denied(
                    "Execution requires the internal async queue",
                ));
            }
            rt.claim_execution(&queue, &req)
        })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            rt.change_visibility(&queue, &req.receipt_handle, req.visibility_timeout)
        })
    }

    fn change_message_visibility_batch<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        self.storage_operation(req.clone(), |engine, req| {
            validate_batch_structure(req.entries.iter().map(|e| e.id.as_str()), req.entries.len())?;
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            let mut resp = ChangeMessageVisibilityBatchResp::default();
            for entry in &req.entries {
                match rt.change_visibility(&queue, &entry.receipt_handle, entry.visibility_timeout)
                {
                    Ok(()) => resp
                        .successful
                        .push(ChangeMessageVisibilityBatchResultEntry {
                            id: entry.id.clone(),
                        }),
                    Err(err) => resp.failed.push(batch_err(&entry.id, err)),
                }
            }
            Ok(resp)
        })
    }

    fn add_permission<'a>(&'a self, req: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (ns, name) = parse_queue_url_parts(&req.queue_url, "root")?;
            let pk = crate::catalog::SqsCatalog::queue_pk(&ns, &name);
            engine.with_active_queue_lifecycle(&pk, || {
                engine.catalog.add_permission(&req)?;
                Ok(())
            })
        })
    }

    fn remove_permission<'a>(&'a self, req: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (ns, name) = parse_queue_url_parts(&req.queue_url, "root")?;
            let pk = crate::catalog::SqsCatalog::queue_pk(&ns, &name);
            engine.with_active_queue_lifecycle(&pk, || {
                engine.catalog.remove_permission(&req)?;
                Ok(())
            })
        })
    }

    fn tag_queue<'a>(&'a self, req: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (ns, name) = parse_queue_url_parts(&req.queue_url, "root")?;
            let pk = crate::catalog::SqsCatalog::queue_pk(&ns, &name);
            engine.with_active_queue_lifecycle(&pk, || {
                engine.catalog.tag_queue(&req.queue_url, &req.tags)
            })
        })
    }

    fn untag_queue<'a>(&'a self, req: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        self.storage_operation(req.clone(), |engine, req| {
            let (ns, name) = parse_queue_url_parts(&req.queue_url, "root")?;
            let pk = crate::catalog::SqsCatalog::queue_pk(&ns, &name);
            engine.with_active_queue_lifecycle(&pk, || {
                engine.catalog.untag_queue(&req.queue_url, &req.tag_keys)
            })
        })
    }

    fn list_queue_tags<'a>(
        &'a self,
        req: &'a ListQueueTagsReq,
    ) -> SqsFuture<'a, ListQueueTagsResp> {
        self.storage_operation(req.clone(), |engine, req| {
            let queue = engine.catalog.get_queue_by_url(&req.queue_url, "root")?;
            Ok(ListQueueTagsResp { tags: queue.tags })
        })
    }

    fn list_dead_letter_source_queues<'a>(
        &'a self,
        req: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        self.storage_operation(req.clone(), |engine, req| {
            let queue = engine.catalog.get_queue_by_url(&req.queue_url, "root")?;
            let (queue_urls, next_token) = engine.catalog.list_dlq_source_queues(
                &queue.queue_arn,
                req.next_token.as_deref(),
                req.max_results,
            )?;
            Ok(ListDeadLetterSourceQueuesResp {
                queue_urls,
                next_token,
            })
        })
    }

    fn start_message_move_task<'a>(
        &'a self,
        req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        self.storage_operation(req.clone(), |engine, req| engine.start_move_task_impl(&req))
    }

    fn cancel_message_move_task<'a>(
        &'a self,
        req: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        self.storage_operation(req.clone(), |engine, req| {
            engine.cancel_move_task_impl(&req)
        })
    }

    fn list_message_move_tasks<'a>(
        &'a self,
        req: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        self.storage_operation(req.clone(), |engine, req| engine.list_move_tasks_impl(&req))
    }

    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        self.storage_operation(queue_url.to_owned(), |engine, queue_url| {
            let queue = engine.catalog.get_queue_by_url(&queue_url, "root")?;
            Ok(QueueAuthzInfo {
                queue_arn: queue.queue_arn,
                namespace: queue.namespace,
                policy_json: queue.policy,
            })
        })
    }

    fn peek_messages<'a>(&'a self, req: &'a PeekMessagesReq) -> SqsFuture<'a, PeekMessagesResp> {
        self.storage_operation(req.clone(), |engine, req| {
            let (queue, rt) = engine.resolve_queue(&req.queue_url)?;
            rt.peek_messages(&queue, &req)
        })
    }

    fn claim_message_by_cursor<'a>(
        &'a self,
        req: &'a ClaimMessageByCursorReq,
    ) -> SqsFuture<'a, ClaimMessageByCursorResp> {
        self.storage_operation(req.clone(), |engine, req| engine.claim_by_cursor_impl(&req))
    }
}
