//! Deterministic regression tests for `SqsAsyncInvocationQueue`:
//! - Finding 1: in-place upgrade of pre-existing `_gamja.function.async` on `QueueNameExists`
//! - Finding 3: draining shared safety-net `_gamja.function.dlq` into isolated per-account DLQs
//! - Finding 4: non-destructive cursor-paginated `list_dead_letters` & filtered `redrive_dead_letters`
//!   beyond 1,000 noise messages without calling `receive_message` / `change_message_visibility`
//! - Finding 7: keeping receive times independent from execution admission
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use contracts::sqs::{
    ChangeMessageVisibilityReq, ClaimMessageByCursorReq, ClaimMessageByCursorResp, CreateQueueReq,
    CreateQueueResp, DeleteMessageReq, FUNCTION_ASYNC_QUEUE_NAME, FUNCTION_DLQ_QUEUE_NAME,
    GetQueueUrlReq, GetQueueUrlResp, PeekMessagesReq, PeekMessagesResp, PeekedSqsMessage,
    ReceiveMessageReq, ReceiveMessageResp, SYSTEM_QUEUE_NAMESPACE, SendMessageReq, SendMessageResp,
    SendRedrivenMessageReq, SetQueueAttributesReq, SqsError, SqsErrorCode, SqsFuture, SqsMessage,
    SqsPort, StartMessageMoveTaskReq, StartMessageMoveTaskResp, function_account_dlq_queue_name,
    queue_gamja_arn,
};
use function::{
    dlq::DeadLetterQueue,
    ports::AsyncInvocationQueue,
    record::{AsyncInvocationEnvelope, DeadLetterFailure, FailureSource},
    store::SqsAsyncInvocationQueue,
};
use parking_lot::Mutex;

const REGION: &str = "us-east-1";

struct Msg {
    seq: u64,
    id: String,
    receipt_handle: String,
    body: String,
    receive_count: u32,
    first_receive_ms: Option<u64>,
    sent_ts_ms: u64,
    visible: bool,
}

#[derive(Default)]
struct QueueState {
    attributes: BTreeMap<String, String>,
    messages: Vec<Msg>,
}

#[derive(Default)]
struct MockSqs {
    seq: AtomicU64,
    clock_ms: AtomicU64,
    queues: Mutex<BTreeMap<String, QueueState>>,
    receive_calls_by_queue: Mutex<BTreeMap<String, usize>>,
    visibility_calls_by_queue: Mutex<BTreeMap<String, usize>>,
    fail_send_to_queue: Mutex<Option<String>>,
}

impl MockSqs {
    fn new(start_ms: u64) -> Arc<Self> {
        let s = Self::default();
        s.clock_ms.store(start_ms, Ordering::Relaxed);
        Arc::new(s)
    }

    fn advance_ms(&self, delta: u64) {
        self.clock_ms.fetch_add(delta, Ordering::Relaxed);
    }

    fn now(&self) -> u64 {
        self.clock_ms.load(Ordering::Relaxed)
    }

    fn seed_existing_queue(&self, name: &str, attributes: BTreeMap<String, String>) -> String {
        let url = format!("/{SYSTEM_QUEUE_NAMESPACE}/{name}");
        self.queues.lock().insert(
            url.clone(),
            QueueState {
                attributes,
                messages: Vec::new(),
            },
        );
        url
    }

    fn queue_attrs(&self, url: &str) -> BTreeMap<String, String> {
        self.queues
            .lock()
            .get(url)
            .map(|q| q.attributes.clone())
            .unwrap_or_default()
    }

    fn queue_len(&self, url: &str) -> usize {
        self.queues
            .lock()
            .get(url)
            .map(|q| q.messages.len())
            .unwrap_or(0)
    }
}

impl SqsPort for MockSqs {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async move {
            let url = format!("/{}/{}", req.namespace, req.queue_name);
            let mut queues = self.queues.lock();
            if let Some(existing) = queues.get(&url) {
                if existing.attributes != req.attributes {
                    return Err(SqsError::new(
                        SqsErrorCode::QueueNameExists,
                        "Queue already exists with different attributes",
                    ));
                }
            } else {
                queues.insert(
                    url.clone(),
                    QueueState {
                        attributes: req.attributes.clone(),
                        messages: Vec::new(),
                    },
                );
            }
            Ok(CreateQueueResp {
                queue_url: url,
                queue_arn: queue_gamja_arn(REGION, &req.namespace, &req.queue_name),
            })
        })
    }

    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        Box::pin(async move {
            let url = format!("/{}/{}", req.namespace, req.queue_name);
            if self.queues.lock().contains_key(&url) {
                Ok(GetQueueUrlResp { queue_url: url })
            } else {
                Err(SqsError::non_existent_queue())
            }
        })
    }

    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let mut queues = self.queues.lock();
            let q = queues
                .get_mut(&req.queue_url)
                .ok_or_else(SqsError::non_existent_queue)?;
            for (k, v) in &req.attributes {
                q.attributes.insert(k.clone(), v.clone());
            }
            Ok(())
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            if self
                .fail_send_to_queue
                .lock()
                .as_deref()
                .is_some_and(|u| u == req.queue_url)
            {
                return Err(SqsError::internal("injected send failure"));
            }
            let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
            let now = self.now();
            self.queues
                .lock()
                .entry(req.queue_url.clone())
                .or_default()
                .messages
                .push(Msg {
                    seq,
                    id: format!("m-{seq}"),
                    receipt_handle: format!("rh-{seq}"),
                    body: req.message_body.clone(),
                    receive_count: 0,
                    first_receive_ms: None,
                    sent_ts_ms: now,
                    visible: true,
                });
            Ok(SendMessageResp {
                message_id: format!("m-{seq}"),
                ..Default::default()
            })
        })
    }

    fn send_redriven_message<'a>(&'a self, req: &'a SendRedrivenMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move { self.send_message(&req.message).await.map(|_| ()) })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            *self
                .receive_calls_by_queue
                .lock()
                .entry(req.queue_url.clone())
                .or_default() += 1;
            let max = req.max_number_of_messages.unwrap_or(1) as usize;
            let now = self.now();
            let mut queues = self.queues.lock();
            let Some(q) = queues.get_mut(&req.queue_url) else {
                return Ok(ReceiveMessageResp {
                    messages: Vec::new(),
                });
            };
            let mut out = Vec::new();
            for msg in &mut q.messages {
                if out.len() >= max {
                    break;
                }
                if !msg.visible {
                    continue;
                }
                msg.visible = false;
                msg.receive_count += 1;
                let first = *msg.first_receive_ms.get_or_insert(now);
                let mut attrs = BTreeMap::new();
                if req
                    .attribute_names
                    .iter()
                    .any(|a| a == "ApproximateReceiveCount")
                {
                    attrs.insert(
                        "ApproximateReceiveCount".into(),
                        msg.receive_count.to_string(),
                    );
                }
                if req.attribute_names.iter().any(|a| a == "SentTimestamp") {
                    attrs.insert("SentTimestamp".into(), msg.sent_ts_ms.to_string());
                }
                if req
                    .attribute_names
                    .iter()
                    .any(|a| a == "ApproximateFirstReceiveTimestamp")
                {
                    attrs.insert("ApproximateFirstReceiveTimestamp".into(), first.to_string());
                }
                out.push(SqsMessage {
                    message_id: msg.id.clone(),
                    receipt_handle: msg.receipt_handle.clone(),
                    body: msg.body.clone(),
                    attributes: attrs,
                    ..Default::default()
                });
            }
            Ok(ReceiveMessageResp { messages: out })
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(q) = self.queues.lock().get_mut(&req.queue_url) {
                q.messages
                    .retain(|m| m.receipt_handle != req.receipt_handle);
            }
            Ok(())
        })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            *self
                .visibility_calls_by_queue
                .lock()
                .entry(req.queue_url.clone())
                .or_default() += 1;
            if let Some(q) = self.queues.lock().get_mut(&req.queue_url) {
                for m in &mut q.messages {
                    if m.receipt_handle == req.receipt_handle {
                        m.visible = req.visibility_timeout == 0;
                    }
                }
            }
            Ok(())
        })
    }

    fn peek_messages<'a>(&'a self, req: &'a PeekMessagesReq) -> SqsFuture<'a, PeekMessagesResp> {
        Box::pin(async move {
            let after_seq = match req.cursor.as_deref() {
                None => 0u64,
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?,
            };
            let max = req.max_number_of_messages.unwrap_or(10).clamp(1, 100) as usize;
            let queues = self.queues.lock();
            let mut out = Vec::new();
            let mut has_more = false;
            if let Some(q) = queues.get(&req.queue_url) {
                for m in q.messages.iter().filter(|m| m.seq > after_seq) {
                    if out.len() >= max {
                        has_more = true;
                        break;
                    }
                    let mut attrs = BTreeMap::new();
                    attrs.insert("SentTimestamp".into(), m.sent_ts_ms.to_string());
                    attrs.insert(
                        "ApproximateReceiveCount".into(),
                        m.receive_count.to_string(),
                    );
                    out.push(PeekedSqsMessage {
                        cursor: m.seq.to_string(),
                        message: SqsMessage {
                            message_id: m.id.clone(),
                            receipt_handle: String::new(),
                            body: m.body.clone(),
                            attributes: attrs,
                            ..Default::default()
                        },
                    });
                }
            }
            let next_cursor = has_more
                .then(|| out.last().map(|p| p.cursor.clone()))
                .flatten();
            Ok(PeekMessagesResp {
                messages: out,
                next_cursor,
            })
        })
    }

    fn claim_message_by_cursor<'a>(
        &'a self,
        req: &'a ClaimMessageByCursorReq,
    ) -> SqsFuture<'a, ClaimMessageByCursorResp> {
        Box::pin(async move {
            let seq = req
                .cursor
                .parse::<u64>()
                .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?;
            let mut queues = self.queues.lock();
            let Some(msg) = queues.get_mut(&req.queue_url).and_then(|q| {
                q.messages
                    .iter_mut()
                    .find(|m| m.seq == seq && m.id == req.message_id && m.visible)
            }) else {
                return Ok(ClaimMessageByCursorResp { message: None });
            };
            msg.visible = false;
            let mut attrs = BTreeMap::new();
            attrs.insert("SentTimestamp".into(), msg.sent_ts_ms.to_string());
            attrs.insert(
                "ApproximateReceiveCount".into(),
                msg.receive_count.to_string(),
            );
            Ok(ClaimMessageByCursorResp {
                message: Some(SqsMessage {
                    message_id: msg.id.clone(),
                    receipt_handle: msg.receipt_handle.clone(),
                    body: msg.body.clone(),
                    attributes: attrs,
                    ..Default::default()
                }),
            })
        })
    }

    fn start_message_move_task<'a>(
        &'a self,
        _req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        Box::pin(async {
            Ok(StartMessageMoveTaskResp {
                task_handle: "task-1".into(),
            })
        })
    }

    fn delete_queue<'a>(&'a self, _: &'a contracts::sqs::DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        _: &'a contracts::sqs::GetQueueAttributesReq,
    ) -> SqsFuture<'a, contracts::sqs::GetQueueAttributesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn purge_queue<'a>(&'a self, _: &'a contracts::sqs::PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn send_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::SendMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::SendMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::DeleteMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::DeleteMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::ChangeMessageVisibilityBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn add_permission<'a>(&'a self, _: &'a contracts::sqs::AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn remove_permission<'a>(
        &'a self,
        _: &'a contracts::sqs::RemovePermissionReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn tag_queue<'a>(&'a self, _: &'a contracts::sqs::TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn untag_queue<'a>(&'a self, _: &'a contracts::sqs::UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queue_tags<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueueTagsReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueueTagsResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListDeadLetterSourceQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        _: &'a contracts::sqs::CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, contracts::sqs::CancelMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        _: &'a contracts::sqs::ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, contracts::sqs::ListMessageMoveTasksResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_authz_info<'a>(
        &'a self,
        _: &'a str,
    ) -> SqsFuture<'a, contracts::sqs::QueueAuthzInfo> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
}

fn sample_env(ns: &str, fn_name: &str, req_id: &str) -> AsyncInvocationEnvelope {
    AsyncInvocationEnvelope {
        request_id: req_id.into(),
        namespace: ns.into(),
        function_name: fn_name.into(),
        qualifier: None,
        function_instance_id: Some("inst-1".into()),
        payload: r#"{"ok":true}"#.into(),
        enqueued_at_ms: 1_000_000,
        attempt: 0,
        first_attempt_ms: None,
        failure: None,
    }
}

#[tokio::test]
async fn ensure_upgrades_preexisting_async_queue_in_place_on_queue_name_exists() {
    let sqs = MockSqs::new(1_000_000);
    // Simulate a cluster upgraded from an earlier version where `_gamja.function.async`
    // already existed WITHOUT `RedrivePolicy`.
    let mut legacy_attrs = BTreeMap::new();
    legacy_attrs.insert("MaximumMessageSize".into(), "1048576".into());
    legacy_attrs.insert("MessageRetentionPeriod".into(), "86400".into());
    let async_url = sqs.seed_existing_queue(FUNCTION_ASYNC_QUEUE_NAME, legacy_attrs);

    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .expect("ensure must upgrade pre-existing queue instead of failing on QueueNameExists");
    assert_eq!(queue.queue_url(), async_url);

    let attrs = sqs.queue_attrs(&async_url);
    let redrive = attrs
        .get("RedrivePolicy")
        .expect("RedrivePolicy must be attached in-place");
    let parsed: serde_json::Value = serde_json::from_str(redrive).unwrap();
    assert_eq!(
        parsed["deadLetterTargetArn"],
        queue_gamja_arn(REGION, SYSTEM_QUEUE_NAMESPACE, FUNCTION_DLQ_QUEUE_NAME)
    );
    assert_eq!(parsed["maxReceiveCount"], 100);
}

#[tokio::test]
async fn safety_net_dlq_demuxes_into_isolated_account_dlqs_with_failure_metadata() {
    let sqs = MockSqs::new(2_000_000);
    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .unwrap();

    // Seed raw crash-looped messages (failure = None) directly into `_gamja.function.dlq`
    // for two distinct accounts.
    for (ns, fn_name, req_id) in [
        ("acct-a", "fn-a", "req-poison-a"),
        ("acct-b", "fn-b", "req-poison-b"),
    ] {
        sqs.send_message(&SendMessageReq {
            queue_url: queue.system_dlq_url().to_owned(),
            message_body: serde_json::to_string(&sample_env(ns, fn_name, req_id)).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    }

    // Inject transient enqueue failure for acct-b: acct-a drains, acct-b remains in safety-net DLQ!
    let acct_b_dlq_url = format!(
        "/{}/{}",
        SYSTEM_QUEUE_NAMESPACE,
        function_account_dlq_queue_name("acct-b")
    );
    *sqs.fail_send_to_queue.lock() = Some(acct_b_dlq_url);
    assert!(queue.drain_safety_net_dlq(10).await.is_err());
    assert_eq!(
        sqs.queue_len(queue.system_dlq_url()),
        1,
        "failed account enqueue must restore visibility and keep message in safety-net DLQ"
    );

    // Clear fault: ListDeadLetters for acct-a drains remaining messages into their own accounts.
    *sqs.fail_send_to_queue.lock() = None;
    let a_list = queue
        .list_dead_letters("acct-a", None, None, 50)
        .await
        .unwrap();
    assert_eq!(a_list.dead_letters.len(), 1);
    assert_eq!(a_list.dead_letters[0].request_id, "req-poison-a");
    let a_failure = a_list.dead_letters[0]
        .failure
        .as_ref()
        .expect("synthesized failure metadata must be populated");
    assert_eq!(a_failure.last_error_type, "MaxReceiveCountExceeded");
    assert_eq!(a_failure.attempts, 0);

    let b_list = queue
        .list_dead_letters("acct-b", None, None, 50)
        .await
        .unwrap();
    assert_eq!(b_list.dead_letters.len(), 1);
    assert_eq!(b_list.dead_letters[0].request_id, "req-poison-b");
    assert_eq!(sqs.queue_len(queue.system_dlq_url()), 0);
}

#[tokio::test]
async fn filtered_list_and_redrive_beyond_1000_messages_never_truncate_or_mutate_visibility() {
    let sqs = MockSqs::new(3_000_000);
    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .unwrap();

    // Seed 1,050 unrelated messages followed by 5 matching messages for `fn-target`.
    let make_dlq_env = |fn_name: &str, idx: usize| {
        let mut env = sample_env("acct-big", fn_name, &format!("req-{fn_name}-{idx}"));
        env.failure = Some(DeadLetterFailure {
            attempts: 3,
            last_error_type: "Error".into(),
            last_error_message: "boom".into(),
            first_attempt_ms: 3_000_000,
            last_attempt_ms: 3_001_000,
            source: FailureSource::Async,
        });
        env
    };
    for i in 0..1_050 {
        queue
            .enqueue_dead_letter("acct-big", make_dlq_env("fn-noise", i))
            .await
            .unwrap();
    }
    for i in 0..5 {
        queue
            .enqueue_dead_letter("acct-big", make_dlq_env("fn-target", i))
            .await
            .unwrap();
    }

    let (account_dlq_url, _) = queue.ensure_account_dlq("acct-big").await.unwrap();

    // Paginate ListDeadLetters(function = Some("fn-target")) until next_page is None.
    let mut found = Vec::new();
    let mut page_token = None;
    let mut pages = 0;
    loop {
        pages += 1;
        let resp = queue
            .list_dead_letters("acct-big", Some("fn-target"), page_token.as_deref(), 50)
            .await
            .unwrap();
        found.extend(resp.dead_letters);
        if resp.next_page.is_none() {
            break;
        }
        page_token = resp.next_page;
        assert!(pages <= 5, "pagination must terminate");
    }
    assert_eq!(
        pages, 2,
        "first page hits 1,000-msg scan cap with next_page cursor; second page finds all 5"
    );
    assert_eq!(found.len(), 5);

    // Zero receive_message or change_message_visibility calls on the account DLQ!
    assert_eq!(
        sqs.receive_calls_by_queue
            .lock()
            .get(&account_dlq_url)
            .copied()
            .unwrap_or(0),
        0,
        "ListDeadLetters must never call ReceiveMessage on account DLQ"
    );
    assert_eq!(
        sqs.visibility_calls_by_queue
            .lock()
            .get(&account_dlq_url)
            .copied()
            .unwrap_or(0),
        0,
        "ListDeadLetters must never call ChangeMessageVisibility on account DLQ"
    );

    // Filtered RedriveDeadLetters finds and redrives all 5 `fn-target` messages past 1,050 noise messages.
    let redrive = queue
        .redrive_dead_letters("acct-big", Some("fn-target"), Some(5), None)
        .await
        .unwrap();
    assert_eq!(redrive.redriven_count, Some(5));
    assert_eq!(sqs.queue_len(&account_dlq_url), 1_050);
    assert_eq!(sqs.queue_len(queue.queue_url()), 5);
    assert_eq!(
        sqs.receive_calls_by_queue
            .lock()
            .get(&account_dlq_url)
            .copied()
            .unwrap_or(0),
        0,
        "filtered RedriveDeadLetters must never call ReceiveMessage on account DLQ"
    );
}

#[tokio::test]
async fn unclaimed_receives_and_fresh_redrive_have_no_execution_timestamp() {
    let sqs = MockSqs::new(5_000_000);
    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .unwrap();

    // Enqueue with enqueued_at_ms = 5_000_000, then advance 30s before first poll.
    let mut env = sample_env("acct-ts", "fn-ts", "req-ts-1");
    env.enqueued_at_ms = 5_000_000;
    queue.enqueue(env).await.unwrap();

    sqs.advance_ms(30_000); // now = 5_030_000 (first receive)
    let first = queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].envelope.attempt, 0);
    assert_eq!(first[0].envelope.first_attempt_ms, None);

    // Nack and retry 15s later: ApproximateFirstReceiveTimestamp MUST remain 5_030_000.
    queue
        .nack_with_delay(&first[0].receipt_handle, 0)
        .await
        .unwrap();
    sqs.advance_ms(15_000); // now = 5_045_000 (second receive)
    let second = queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].envelope.attempt, 0);
    assert_eq!(second[0].envelope.first_attempt_ms, None);
    queue.ack(&second[0].receipt_handle).await.unwrap();

    // Dead-letter and redrive 60s later: first_attempt_ms must reset until the next admission.
    let mut dlq_env = second[0].envelope.clone();
    dlq_env.failure = Some(DeadLetterFailure {
        attempts: 2,
        last_error_type: "Error".into(),
        last_error_message: "boom".into(),
        first_attempt_ms: 5_030_000,
        last_attempt_ms: 5_045_000,
        source: FailureSource::Async,
    });
    queue.enqueue_dead_letter("acct-ts", dlq_env).await.unwrap();
    sqs.advance_ms(60_000); // now = 5_105_000
    queue
        .redrive_dead_letters("acct-ts", Some("fn-ts"), Some(1), None)
        .await
        .unwrap();
    sqs.advance_ms(5_000); // now = 5_110_000
    let redriven = queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(redriven.len(), 1);
    assert_eq!(redriven[0].envelope.attempt, 0);
    assert_eq!(redriven[0].envelope.first_attempt_ms, None);
}

mod real_storage {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use contracts::{
        slab::{CompactReport, ExtentPtr, SlabPort},
        sqs::{GetQueueAttributesReq, ListMessageMoveTasksReq, PurgeQueueReq},
        storage::KvDurabilityPort,
    };
    use model::{Result, cdc::Sketch, time::Clock};
    use sqs::{
        SqsConfig, SqsEngine, SqsStoreRouter,
        cell::store::{CellDurableStore, queue_hash},
    };
    use std::{
        io::Read,
        path::Path,
        sync::{atomic::AtomicBool, mpsc},
        time::Duration,
    };
    use table::engine::TableEngine;
    use volume::{Limits, Store, device::Group};

    // Test messages fit inline; a slab allocation would indicate the fixture is no longer small.
    struct InlineSlab;
    impl SlabPort for InlineSlab {
        fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
            unreachable!()
        }
        fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
            unreachable!()
        }
        fn get(&self, _: &ExtentPtr) -> Result<bytes::Bytes> {
            unreachable!()
        }
        fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
            unreachable!()
        }
        fn release(&self, _: &ExtentPtr) -> Result<()> {
            unreachable!()
        }
        fn compact(&self) -> Result<CompactReport> {
            unreachable!()
        }
    }

    struct ManualClock(AtomicU64);
    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    impl ManualClock {
        fn advance(&self, delta: u64) {
            self.0.fetch_add(delta, Ordering::SeqCst);
        }
    }

    type Gate = (tokio::sync::oneshot::Sender<()>, mpsc::Receiver<()>);
    #[derive(Default)]
    struct WriteGate {
        next: Mutex<Option<Gate>>,
        after_next: Mutex<Option<Gate>>,
        reject_once: AtomicBool,
        lose_reply: AtomicBool,
    }
    impl WriteGate {
        fn hold_next(&self) -> (tokio::sync::oneshot::Receiver<()>, mpsc::Sender<()>) {
            let (entered, wait_entered) = tokio::sync::oneshot::channel();
            let (release, wait_release) = mpsc::channel();
            *self.next.lock() = Some((entered, wait_release));
            (wait_entered, release)
        }
        fn hold_next_after_commit(&self) -> (tokio::sync::oneshot::Receiver<()>, mpsc::Sender<()>) {
            let (entered, wait_entered) = tokio::sync::oneshot::channel();
            let (release, wait_release) = mpsc::channel();
            *self.after_next.lock() = Some((entered, wait_release));
            (wait_entered, release)
        }
    }
    impl KvDurabilityPort for WriteGate {
        fn before_write(&self, _: u64) -> Result<()> {
            let gate = self.next.lock().take();
            if let Some((entered, release)) = gate {
                entered.send(()).unwrap();
                release.recv_timeout(Duration::from_secs(20)).unwrap();
            }
            if self.reject_once.swap(false, Ordering::SeqCst) {
                return Err(model::Error::Conflict(
                    "injected destination write rejection".into(),
                ));
            }
            Ok(())
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            if self.lose_reply.swap(false, Ordering::SeqCst) {
                return Err(model::Error::Conflict("lost commit reply".into()));
            }
            let gate = self.after_next.lock().take();
            if let Some((entered, release)) = gate {
                entered.send(()).unwrap();
                release.recv_timeout(Duration::from_secs(20)).unwrap();
            }
            Ok(())
        }
    }

    struct Router {
        stores: [Arc<Store>; 4],
        destination_gate: Arc<WriteGate>,
        source_gate: Arc<WriteGate>,
    }
    impl SqsStoreRouter for Router {
        fn open_queue_handles(
            &self,
            key: &[u8],
        ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
            let key = std::str::from_utf8(key).unwrap();
            let hash = queue_hash(key);
            let store = self.stores[usize::from(hash[0]) % self.stores.len()].clone();
            let durability: Arc<dyn KvDurabilityPort> = if key.split_once('#').unwrap().0
                == sqs::catalog::SqsCatalog::queue_pk(
                    SYSTEM_QUEUE_NAMESPACE,
                    FUNCTION_ASYNC_QUEUE_NAME,
                ) {
                self.destination_gate.clone()
            } else {
                self.source_gate.clone()
            };
            Ok((store, durability))
        }
    }

    fn open(path: &Path, clock: Arc<ManualClock>) -> (Arc<SqsEngine>, Arc<Router>) {
        let stores = std::array::from_fn(|idx| {
            let path = path.join(format!("queue-{idx}.img"));
            let group = if path.exists() {
                Group::open(&[path]).unwrap()
            } else {
                Group::create_image(path, 128 << 20).unwrap()
            };
            Arc::new(Store::new(group, Limits::default()).unwrap())
        });
        let router = Arc::new(Router {
            stores,
            destination_gate: Default::default(),
            source_gate: Default::default(),
        });
        let slab: Arc<dyn SlabPort> = Arc::new(InlineSlab);
        let tables = Arc::new(TableEngine::new(
            router.stores[0].clone(),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let engine = SqsEngine::open_with_router_and_clock(
            router.clone(),
            slab,
            tables.clone(),
            tables,
            SqsConfig::default(),
            clock,
        );
        (engine, router)
    }

    fn failed(ns: &str, name: &str, id: &str) -> AsyncInvocationEnvelope {
        let mut envelope = sample_env(ns, name, id);
        envelope.failure = Some(DeadLetterFailure {
            attempts: 3,
            last_error_type: "Error".into(),
            last_error_message: "failed".into(),
            first_attempt_ms: 1_001_000,
            last_attempt_ms: 1_003_000,
            source: FailureSource::Async,
        });
        envelope
    }

    fn assert_empty(engine: &SqsEngine, router: &Router, name: &str) {
        let pk = sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, name);
        let pk = engine.queue_storage_key(&pk).unwrap();
        let (store, _) = router.open_queue_handles(pk.as_bytes()).unwrap();
        let durable = CellDurableStore::new(store, Arc::new(InlineSlab));
        let mut count = 0;
        durable
            .visit_queue_messages(&queue_hash(&pk), |_| {
                count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 0, "durable queue {name} has residual messages");
    }

    #[tokio::test]
    async fn expired_empty_peek_page_does_not_hide_live_messages() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(1_000_000)));
        let (engine, router) = open(dir.path(), clock.clone());
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let ns = "expired-prefix";
        let (url, _) = queue.ensure_account_dlq(ns).await.unwrap();
        engine
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: url.clone(),
                attributes: [("MessageRetentionPeriod".into(), "60".into())].into(),
            })
            .await
            .unwrap();
        // The target is sent into the last cell, after more than MAX_RAW_PEEK_SCAN expired rows.
        for i in 0..319 {
            queue
                .enqueue_dead_letter(ns, failed(ns, "noise", &format!("expired-{i}")))
                .await
                .unwrap();
        }
        clock.advance(61_000);
        queue
            .enqueue_dead_letter(ns, failed(ns, "target", "live"))
            .await
            .unwrap();
        let raw_page = engine
            .peek_messages(&PeekMessagesReq {
                queue_url: url.clone(),
                max_number_of_messages: Some(100),
                cursor: None,
            })
            .await
            .unwrap();
        assert!(raw_page.messages.is_empty());
        assert!(
            raw_page.next_cursor.is_some(),
            "bounded raw scan must expose an empty continuing page"
        );
        let listed = queue
            .list_dead_letters(ns, Some("target"), None, 50)
            .await
            .unwrap();
        assert_eq!(listed.dead_letters.len(), 1);
        assert_eq!(listed.dead_letters[0].request_id, "live");
        let moved = queue
            .redrive_dead_letters(ns, Some("target"), Some(1), None)
            .await
            .unwrap();
        assert_eq!(moved.redriven_count, Some(1));
        let delivery = queue.poll(1, 0, 30).await.unwrap().pop().unwrap();
        assert_eq!(delivery.envelope.request_id, "live");
        queue.ack(&delivery.receipt_handle).await.unwrap();
        engine
            .purge_queue(&PurgeQueueReq { queue_url: url })
            .await
            .unwrap();
        assert_empty(&engine, &router, &function_account_dlq_queue_name(ns));
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    mod scale {
        #[tokio::test]
        async fn filtered_redrive_resumes_after_capped_scan() {
            super::filtered_redrive(2_415, Some(2)).await;
        }
        #[tokio::test]
        #[ignore = "heavy: full filtered scan budget"]
        async fn filtered_redrive_resumes_beyond_10000_unrelated_real_messages() {
            super::filtered_redrive(10_415, None).await;
        }
    }
    #[cfg(test)]
    async fn filtered_redrive(noise: usize, limit: Option<usize>) {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(2_000_000)));
        let (engine, router) = open(dir.path(), clock);
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let ns = "long-prefix";
        let (url, _) = queue.ensure_account_dlq(ns).await.unwrap();
        // Round-robin writes put the target in cell 15, behind all unrelated
        // entries in cursor order. Both prefixes exceed their scan budget.
        for i in 0..noise {
            queue
                .enqueue_dead_letter(ns, failed(ns, "noise", &format!("noise-{i}")))
                .await
                .unwrap();
        }
        queue
            .enqueue_dead_letter(ns, failed(ns, "target", "late-match"))
            .await
            .unwrap();
        let first = queue
            .redrive_dead_letters(ns, Some("target"), limit, None)
            .await
            .unwrap();
        assert_eq!(first.redriven_count, Some(0));
        let continuation = first
            .next_page
            .expect("scan budget must return a continuation");
        let second = queue
            .redrive_dead_letters(ns, Some("target"), limit, Some(&continuation))
            .await
            .unwrap();
        assert_eq!(second.redriven_count, Some(1));
        assert!(second.next_page.is_none());
        let delivery = queue.poll(1, 0, 30).await.unwrap().pop().unwrap();
        assert_eq!(delivery.envelope.request_id, "late-match");
        queue.ack(&delivery.receipt_handle).await.unwrap();
        engine
            .purge_queue(&PurgeQueueReq { queue_url: url })
            .await
            .unwrap();
        assert_empty(&engine, &router, &function_account_dlq_queue_name(ns));
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn held_destination_activation_allows_concurrent_open_and_drains_on_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, router) = open(dir.path(), Arc::new(ManualClock(AtomicU64::new(3_000_000))));
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let url = queue.queue_url().to_owned();
        let (entered, release) = router.destination_gate.hold_next();
        let held =
            tokio::spawn(async move { queue.enqueue(sample_env("acct", "target", "held")).await });
        entered.await.unwrap();

        // The competing opener must install a runtime before we release the first
        // activation. Both the local lifecycle lock and shared route must be free.
        let attrs = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
        assert_eq!(attrs.attributes["ApproximateNumberOfMessages"], "0");
        router
            .destination_gate
            .reject_once
            .store(true, Ordering::SeqCst);
        release.send(()).unwrap();
        assert!(held.await.unwrap().is_err());
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);

        // Retirement drains all admitted activations, including the rejected one.
        engine
            .delete_queue(&contracts::sqs::DeleteQueueReq { queue_url: url })
            .await
            .unwrap();
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn overlapping_filtered_and_unfiltered_redrives_have_one_durable_move() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(3_000_000)));
        let (engine, router) = open(dir.path(), clock.clone());
        let queue_a = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let queue_b = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let ns = "redrive-race";
        let (dlq_url, arn) = queue_a.ensure_account_dlq(ns).await.unwrap();

        let wait_task_completed = |expected_handle: String, expected_moved: u64| {
            let engine = engine.clone();
            let arn = arn.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let tasks = engine
                            .list_message_move_tasks(&ListMessageMoveTasksReq {
                                source_arn: arn.clone(),
                                max_results: Some(10),
                            })
                            .await
                            .unwrap();
                        let info = tasks
                            .results
                            .iter()
                            .find(|t| t.task_handle.as_deref() == Some(expected_handle.as_str()))
                            .expect("move task listed");
                        if info.status == "COMPLETED" {
                            assert_eq!(info.approximate_number_of_messages_moved, expected_moved);
                            break;
                        }
                        assert_eq!(info.status, "RUNNING");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();
            }
        };

        // 1. Overlapping rejection path: hold the filtered destination write, start an unfiltered
        //    StartMessageMoveTask, assert it stays RUNNING while the claim is held, then reject
        //    the held destination write and assert the unfiltered task picks up the released claim.
        queue_a
            .enqueue_dead_letter(ns, failed(ns, "target", "recovered-after-reject"))
            .await
            .unwrap();
        let (entered, release) = router.destination_gate.hold_next();
        router
            .destination_gate
            .reject_once
            .store(true, Ordering::SeqCst);
        let qa = queue_a.clone();
        let rejected = tokio::spawn(async move {
            qa.redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
        });
        entered.await.unwrap();
        let task_handle = queue_b
            .redrive_dead_letters(ns, None, None, None)
            .await
            .unwrap()
            .task_handle
            .expect("unfiltered redrive starts move task");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let running = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: arn.clone(),
                max_results: Some(10),
            })
            .await
            .unwrap();
        assert_eq!(
            running
                .results
                .iter()
                .find(|t| t.task_handle.as_deref() == Some(task_handle.as_str()))
                .unwrap()
                .status,
            "RUNNING",
            "unfiltered move task must not complete while a concurrent move claim owns the message"
        );
        release.send(()).unwrap();
        assert!(rejected.await.unwrap().is_err());
        wait_task_completed(task_handle, 1).await;
        assert_empty(&engine, &router, &function_account_dlq_queue_name(ns));
        let deliveries = queue_b.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "recovered-after-reject");
        queue_b.ack(&deliveries[0].receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);

        // 2. Overlapping success path: hold the filtered destination write, verify concurrent
        //    filtered redrive sees 0 and unfiltered move task stays RUNNING until the claim is
        //    deleted after destination durability, then completes with moved=0 and 1 delivery.
        queue_a
            .enqueue_dead_letter(ns, failed(ns, "target", "once"))
            .await
            .unwrap();
        let (entered, release) = router.destination_gate.hold_next();
        let qa = queue_a.clone();
        let first = tokio::spawn(async move {
            qa.redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .unwrap()
        });
        entered.await.unwrap();
        let concurrent = queue_b
            .redrive_dead_letters(ns, Some("target"), Some(1), None)
            .await
            .unwrap();
        assert_eq!(concurrent.redriven_count, Some(0));
        let task_handle = queue_b
            .redrive_dead_letters(ns, None, None, None)
            .await
            .unwrap()
            .task_handle
            .expect("unfiltered redrive starts move task");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let running = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: arn.clone(),
                max_results: Some(10),
            })
            .await
            .unwrap();
        assert_eq!(
            running
                .results
                .iter()
                .find(|t| t.task_handle.as_deref() == Some(task_handle.as_str()))
                .unwrap()
                .status,
            "RUNNING",
            "unfiltered move task must wait until active claim finishes"
        );
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap().redriven_count, Some(1));
        wait_task_completed(task_handle, 0).await;
        assert_empty(&engine, &router, &function_account_dlq_queue_name(ns));
        let deliveries = queue_b.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "once");
        queue_b.ack(&deliveries[0].receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);

        // 3. Orphaned claim lease expiry: if a filtered caller crashes after claiming, the timed
        //    recovery lease returns the message to Ready without bumping receive count and wakes
        //    a waiting unfiltered move task to complete the move.
        queue_a
            .enqueue_dead_letter(ns, failed(ns, "target", "orphan-claim"))
            .await
            .unwrap();
        let peek = engine
            .peek_messages(&PeekMessagesReq {
                queue_url: dlq_url.clone(),
                max_number_of_messages: Some(1),
                cursor: None,
            })
            .await
            .unwrap();
        let entry = &peek.messages[0];
        let claimed = engine
            .claim_message_by_cursor(&ClaimMessageByCursorReq {
                queue_url: dlq_url.clone(),
                cursor: entry.cursor.clone(),
                message_id: entry.message.message_id.clone(),
                visibility_timeout: Some(30),
            })
            .await
            .unwrap();
        assert!(claimed.message.is_some());
        let task_handle = queue_b
            .redrive_dead_letters(ns, None, None, None)
            .await
            .unwrap()
            .task_handle
            .expect("unfiltered redrive starts move task");
        tokio::time::sleep(Duration::from_millis(100)).await;
        clock.advance(31_000);
        engine.drive_wheel_once();
        wait_task_completed(task_handle, 1).await;
        assert_empty(&engine, &router, &function_account_dlq_queue_name(ns));
        let deliveries = queue_b.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "orphan-claim");
        queue_b.ack(&deliveries[0].receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cursor_claim_waits_for_durable_standard_send_publication() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(3_500_000)));
        let (engine, router) = open(dir.path(), clock);
        let ns = "publication-race";
        let sender = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let receiver = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let (url, _) = sender.ensure_account_dlq(ns).await.unwrap();
        // Complete cold generation activation before gating the message commit.
        engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
        let (committed, publish) = router.source_gate.hold_next_after_commit();
        let sending = tokio::spawn(async move {
            sender
                .enqueue_dead_letter(ns, failed(ns, "target", "publication"))
                .await
                .unwrap();
        });
        committed.await.unwrap();

        // Peek is legitimately able to see the committed durable row before the sender's
        // runtime publication. Reserving it for a move must wait for publication.
        let page = receiver
            .list_dead_letters(ns, Some("target"), None, 10)
            .await
            .unwrap();
        assert_eq!(page.dead_letters.len(), 1);
        let (started, wait_started) = tokio::sync::oneshot::channel();
        let mut redrive = tokio::spawn(async move {
            started.send(()).unwrap();
            receiver
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .unwrap()
        });
        wait_started.await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(100), &mut redrive).await;
        publish.send(()).unwrap();
        sending.await.unwrap();
        assert!(early.is_err(), "move must not claim an unpublished send");
        assert_eq!(redrive.await.unwrap().redriven_count, Some(1));

        let attrs = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: url,
                attribute_names: vec!["All".into()],
            })
            .await
            .unwrap()
            .attributes;
        assert_eq!(attrs["ApproximateNumberOfMessages"], "0");
        assert_eq!(attrs["ApproximateNumberOfMessagesNotVisible"], "0");
        assert_empty(&engine, &router, &function_account_dlq_queue_name(ns));
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let deliveries = queue.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "publication");
        queue.ack(&deliveries[0].receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    async fn use_two_receives(engine: &SqsEngine, queue: &SqsAsyncInvocationQueue) {
        let policy = serde_json::json!({
            "deadLetterTargetArn": queue_gamja_arn(REGION, SYSTEM_QUEUE_NAMESPACE, FUNCTION_DLQ_QUEUE_NAME),
            "maxReceiveCount": 2
        }).to_string();
        engine
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: queue.queue_url().into(),
                attributes: [("RedrivePolicy".into(), policy)].into(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn execution_claim_survives_unknown_commit_restart_and_receipt_race() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(4_000_000)));
        let stale;
        {
            let (engine, router) = open(dir.path(), clock.clone());
            let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
                .await
                .unwrap();
            queue
                .enqueue(sample_env("acct", "target", "claim"))
                .await
                .unwrap();
            let delivery = queue.poll(1, 0, 1).await.unwrap().remove(0);
            assert!(
                queue
                    .claim_execution(&delivery, clock.now_ms(), 2, 4)
                    .await
                    .is_err()
            );
            let mut wrong = delivery.clone();
            wrong.message_id.push('x');
            assert!(queue.claim_execution(&wrong, u64::MAX, 2, 4).await.is_err());
            router
                .destination_gate
                .reject_once
                .store(true, Ordering::SeqCst);
            assert!(
                queue
                    .claim_execution(&delivery, u64::MAX, 2, 4)
                    .await
                    .is_err()
            );
            queue
                .nack_with_delay(&delivery.receipt_handle, 0)
                .await
                .unwrap();
            stale = queue.poll(1, 0, 1).await.unwrap().remove(0);
            assert_eq!(stale.envelope.attempt, 0);
            assert_eq!(stale.envelope.first_attempt_ms, None);
            clock.advance(100);
            router
                .destination_gate
                .lose_reply
                .store(true, Ordering::SeqCst);
            assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());
            assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());
            clock.advance(1500);
            engine.drive_wheel_once();
            assert!(queue.poll(1, 0, 1).await.unwrap().is_empty());
            engine.shutdown().await;
        }
        let (engine, router) = open(dir.path(), clock.clone());
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        clock.advance(500);
        assert!(queue.poll(1, 0, 1).await.unwrap().is_empty());
        clock.advance(3000);
        engine.drive_wheel_once();
        let current = queue.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(current.envelope.attempt, 1);
        assert_eq!(current.envelope.first_attempt_ms, Some(4_000_100));
        assert_eq!(current.last_attempt_ms, Some(4_000_100));
        assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let racers = [0, 1].map(|_| {
            let (queue, current, barrier) = (queue.clone(), current.clone(), barrier.clone());
            let handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                barrier.wait();
                handle.block_on(queue.claim_execution(&current, u64::MAX, 2, 1))
            })
        });
        let mut wins = Vec::new();
        for racer in racers {
            if let Ok(a) = racer.await.unwrap() {
                wins.push(a);
            }
        }
        assert_eq!(wins.len(), 1);
        assert_eq!(
            (wins[0].ordinal, wins[0].first_ms, wins[0].last_ms),
            (2, 4_000_100, clock.now_ms())
        );
        clock.advance(2000);
        assert!(
            queue
                .claim_execution(&current, u64::MAX, 3, 1)
                .await
                .is_err()
        );
        engine.drive_wheel_once();
        let exhausted = queue.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(exhausted.envelope.attempt, 2);
        assert!(
            queue
                .claim_execution(&exhausted, u64::MAX, 2, 1)
                .await
                .is_err()
        );
        queue.ack(&exhausted.receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn automatic_sqs_transfer_preserves_exact_attempts_after_restart_and_delayed_drain() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(4_000_000)));
        let ns = "auto-transfer";
        let first_attempt;
        let last_attempt;
        {
            let (engine, _) = open(dir.path(), clock.clone());
            let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
                .await
                .unwrap();
            use_two_receives(&engine, &queue).await;
            queue
                .enqueue(sample_env(ns, "target", "auto"))
                .await
                .unwrap();
            clock.advance(1_000);
            first_attempt = clock.now_ms();
            let delivery = queue.poll(1, 0, 1).await.unwrap().remove(0);
            assert_eq!(
                queue
                    .claim_execution(&delivery, u64::MAX, 2, 1)
                    .await
                    .unwrap()
                    .ordinal,
                1
            );
            clock.advance(2_000);
            engine.drive_wheel_once();
            last_attempt = clock.now_ms();
            let delivery = queue.poll(1, 0, 1).await.unwrap().remove(0);
            assert_eq!(
                queue
                    .claim_execution(&delivery, u64::MAX, 2, 1)
                    .await
                    .unwrap()
                    .ordinal,
                2
            );
            engine.shutdown().await;
        }
        let (engine, router) = open(dir.path(), clock.clone());
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        use_two_receives(&engine, &queue).await;
        // Open the recovered runtime while the last visibility timer is still pending.
        engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: queue.queue_url().into(),
                attribute_names: vec!["All".into()],
            })
            .await
            .unwrap();
        clock.advance(2_000);
        engine.drive_wheel_once();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        let raw = engine
            .peek_messages(&PeekMessagesReq {
                queue_url: queue.system_dlq_url().into(),
                max_number_of_messages: Some(10),
                cursor: None,
            })
            .await
            .unwrap();
        assert_eq!(
            raw.messages.len(),
            1,
            "actual automatic redrive must have completed"
        );
        clock.advance(3_600_000);
        assert_eq!(queue.drain_safety_net_dlq(10).await.unwrap(), 1);
        let listed = queue.list_dead_letters(ns, None, None, 10).await.unwrap();
        let failure = listed.dead_letters[0].failure.as_ref().unwrap();
        assert_eq!(failure.attempts, 2);
        assert_eq!(failure.first_attempt_ms, first_attempt);
        assert_eq!(failure.last_attempt_ms, last_attempt);
        assert_empty(&engine, &router, FUNCTION_DLQ_QUEUE_NAME);
        engine.shutdown().await;
    }
    // Test-only two-replica durability port using the actual conditional TKV1 WAL operations.
    // Both images evaluate guards in commit order; a demoted primary cannot write.
    struct MirroredShard {
        replicas: [Arc<Store>; 2],
        order: Mutex<()>,
    }
    struct MirroredPort {
        shard: Arc<MirroredShard>,
        active: Arc<std::sync::atomic::AtomicUsize>,
        replica: usize,
    }
    impl MirroredPort {
        fn apply(store: &Store, encoded: &[u8]) -> Result<bool> {
            use contracts::storage::{KvBatchOp, Tkv1Limits, decode_tkv1_ops};
            use volume::{KvGuard, KvOp};
            let decoded = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
            let mut guards = Vec::new();
            let mut ops = Vec::new();
            for op in &decoded {
                match op {
                    KvBatchOp::Put(k, v) => ops.push(KvOp::Put(k, v)),
                    KvBatchOp::Delete(k) => ops.push(KvOp::Delete(k)),
                    KvBatchOp::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
                    KvBatchOp::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
                }
            }
            store.commit_kv_ops_checked(&guards, &ops, Duration::from_secs(5))
        }
        fn replicate(&self, encoded: &[u8]) -> Result<bool> {
            let _order = self.shard.order.lock();
            self.before_write(0)?;
            let primary = Self::apply(&self.shard.replicas[self.replica], encoded)?;
            let follower = Self::apply(&self.shard.replicas[1 - self.replica], encoded)?;
            assert_eq!(primary, follower, "replica guards must agree");
            Ok(primary)
        }
    }
    impl KvDurabilityPort for MirroredPort {
        fn before_write(&self, _: u64) -> Result<()> {
            if self.active.load(Ordering::SeqCst) != self.replica {
                return Err(model::Error::Conflict(
                    "demoted replica is a Follower".into(),
                ));
            }
            Ok(())
        }
        fn commit_kv_ops(&self, _: u64, encoded: &[u8]) -> Result<bool> {
            assert!(self.replicate(encoded)?);
            Ok(true)
        }
        fn commit_conditional_kv_ops(
            &self,
            _: u64,
            encoded: &[u8],
        ) -> Result<contracts::storage::KvCommitStatus> {
            use contracts::storage::KvCommitStatus;
            Ok(if self.replicate(encoded)? {
                KvCommitStatus::Committed
            } else {
                KvCommitStatus::ConditionFailed
            })
        }
    }
    struct MirroredRouter {
        shards: [Arc<MirroredShard>; 4],
        active: Arc<std::sync::atomic::AtomicUsize>,
        replica: usize,
    }
    impl SqsStoreRouter for MirroredRouter {
        fn open_queue_handles(
            &self,
            key: &[u8],
        ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
            let hash = queue_hash(std::str::from_utf8(key).unwrap());
            let shard = self.shards[usize::from(hash[0]) % self.shards.len()].clone();
            let store = shard.replicas[self.replica].clone();
            Ok((
                store,
                Arc::new(MirroredPort {
                    shard,
                    active: self.active.clone(),
                    replica: self.replica,
                }),
            ))
        }
    }

    #[tokio::test]
    async fn automatic_attempt_metadata_and_redrive_survive_four_shard_replica_promotion() {
        let dir = tempfile::tempdir().unwrap();
        let open_store = |name: &str| {
            Arc::new(
                Store::new(
                    Group::create_image(dir.path().join(name), 32 << 20).unwrap(),
                    Limits::default(),
                )
                .unwrap(),
            )
        };
        let shards = std::array::from_fn(|shard| {
            Arc::new(MirroredShard {
                replicas: std::array::from_fn(|replica| {
                    open_store(&format!("shard-{shard}-replica-{replica}.img"))
                }),
                order: Mutex::new(()),
            })
        });
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slab: Arc<dyn SlabPort> = Arc::new(InlineSlab);
        let catalog = Arc::new(TableEngine::new(
            open_store("catalog.img"),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let clock = Arc::new(ManualClock(AtomicU64::new(5_000_000)));
        let engine_for = |replica| {
            SqsEngine::open_with_router_and_clock(
                Arc::new(MirroredRouter {
                    shards: shards.clone(),
                    active: active.clone(),
                    replica,
                }),
                slab.clone(),
                catalog.clone(),
                catalog.clone(),
                SqsConfig::default(),
                clock.clone(),
            )
        };
        // Join each replica's background driver before advancing their manual
        // clock. A concurrent tick can dequeue a timer before it makes the
        // message visible, leaving our synchronous tick with nothing to drive.
        let primary = engine_for(0);
        primary.shutdown().await;
        let before = SqsAsyncInvocationQueue::ensure(primary.clone(), REGION)
            .await
            .unwrap();
        use_two_receives(&primary, &before).await;
        let ns = "replica-promotion";
        before
            .enqueue(sample_env(ns, "target", "failover"))
            .await
            .unwrap();
        clock.advance(1_000);
        let first_ms = clock.now_ms();
        let delivery = before.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(
            before
                .claim_execution(&delivery, u64::MAX, 2, 1)
                .await
                .unwrap()
                .ordinal,
            1
        );
        clock.advance(2_000);
        primary.drive_wheel_once();
        let last_ms = clock.now_ms();
        let delivery = before.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(
            before
                .claim_execution(&delivery, u64::MAX, 2, 1)
                .await
                .unwrap()
                .ordinal,
            2
        );
        active.store(1, Ordering::SeqCst);
        assert!(
            before
                .enqueue(sample_env(ns, "target", "fenced"))
                .await
                .is_err()
        );

        let promoted = engine_for(1);
        promoted.shutdown().await;
        let after = SqsAsyncInvocationQueue::ensure(promoted.clone(), REGION)
            .await
            .unwrap();
        use_two_receives(&promoted, &after).await;
        promoted
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: after.queue_url().into(),
                attribute_names: vec!["All".into()],
            })
            .await
            .unwrap();
        clock.advance(2_000);
        promoted.drive_wheel_once();
        clock.advance(3_600_000);
        assert_eq!(after.drain_safety_net_dlq(10).await.unwrap(), 1);
        let page = after
            .list_dead_letters(ns, Some("target"), None, 10)
            .await
            .unwrap();
        assert_eq!(page.dead_letters.len(), 1);
        let failure = page.dead_letters[0].failure.as_ref().unwrap();
        assert_eq!(
            (
                failure.attempts,
                failure.first_attempt_ms,
                failure.last_attempt_ms
            ),
            (2, first_ms, last_ms)
        );
        assert_eq!(
            after
                .redrive_dead_letters(ns, Some("target"), None, None)
                .await
                .unwrap()
                .redriven_count,
            Some(1)
        );
        let deliveries = after.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "failover");
        assert_eq!(deliveries[0].envelope.attempt, 0);
        assert_eq!(deliveries[0].envelope.first_attempt_ms, None);
        assert_eq!(deliveries[0].last_attempt_ms, None);
        let fresh = after
            .claim_execution(&deliveries[0], u64::MAX, 1, 30)
            .await
            .unwrap();
        assert_eq!(
            (fresh.ordinal, fresh.first_ms, fresh.last_ms),
            (1, clock.now_ms(), clock.now_ms())
        );
        after.ack(&deliveries[0].receipt_handle).await.unwrap();
        for replica in 0..2 {
            let router = MirroredRouter {
                shards: shards.clone(),
                active: active.clone(),
                replica,
            };
            for name in [
                FUNCTION_ASYNC_QUEUE_NAME,
                FUNCTION_DLQ_QUEUE_NAME,
                &function_account_dlq_queue_name(ns),
            ] {
                let pk = sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, name);
                let pk = promoted.queue_storage_key(&pk).unwrap();
                let (store, _) = router.open_queue_handles(pk.as_bytes()).unwrap();
                let durable = CellDurableStore::new(store, slab.clone());
                let mut count = 0;
                durable
                    .visit_queue_messages(&queue_hash(&pk), |_| {
                        count += 1;
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(count, 0, "replica {replica}, queue {name}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn filtered_redrive_routes_to_separate_source_and_destination_leaders() {
        use contracts::{
            controller::ReplicaGroupRecord,
            replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
        };
        use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
        use std::{
            collections::HashMap,
            net::{IpAddr, Ipv4Addr, SocketAddr},
            sync::atomic::AtomicUsize,
        };
        use transport::{
            AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig,
            start_multiplex_tls,
        };

        struct LeaderFencedDurability {
            leader_idx: usize,
            queue_pk: String,
            owners: Arc<Mutex<HashMap<String, usize>>>,
            locked_owners: Arc<AtomicBool>,
            foreign_writes: Arc<AtomicUsize>,
            gate: Arc<WriteGate>,
        }
        impl KvDurabilityPort for LeaderFencedDurability {
            fn before_write(&self, commit_seq: u64) -> Result<()> {
                let mut owners = self.owners.lock();
                if let Some(&owner) = owners.get(&self.queue_pk) {
                    if owner != self.leader_idx {
                        self.foreign_writes.fetch_add(1, Ordering::SeqCst);
                        return Err(model::Error::Conflict(
                            format!(
                                "leader {} does not own queue {} (owner {})",
                                self.leader_idx, self.queue_pk, owner
                            )
                            .into(),
                        ));
                    }
                } else if !self.locked_owners.load(Ordering::SeqCst) {
                    owners.insert(self.queue_pk.clone(), self.leader_idx);
                } else {
                    self.foreign_writes.fetch_add(1, Ordering::SeqCst);
                    return Err(model::Error::Conflict(
                        format!(
                            "unexpected queue {} on leader {}",
                            self.queue_pk, self.leader_idx
                        )
                        .into(),
                    ));
                }
                drop(owners);
                self.gate.before_write(commit_seq)
            }
            fn after_commit(&self, a: u64, b: u64) -> Result<()> {
                self.gate.after_commit(a, b)
            }
        }

        struct LeaderRouter {
            leader_idx: usize,
            store: Arc<Store>,
            gate: Arc<WriteGate>,
            owners: Arc<Mutex<HashMap<String, usize>>>,
            locked_owners: Arc<AtomicBool>,
            foreign_writes: Arc<AtomicUsize>,
        }
        impl SqsStoreRouter for LeaderRouter {
            fn open_queue_handles(
                &self,
                key: &[u8],
            ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
                let queue_pk = std::str::from_utf8(key)
                    .unwrap()
                    .split_once('#')
                    .unwrap()
                    .0
                    .to_owned();
                Ok((
                    self.store.clone(),
                    Arc::new(LeaderFencedDurability {
                        leader_idx: self.leader_idx,
                        queue_pk,
                        owners: self.owners.clone(),
                        locked_owners: self.locked_owners.clone(),
                        foreign_writes: self.foreign_writes.clone(),
                        gate: self.gate.clone(),
                    }),
                ))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let slab: Arc<dyn SlabPort> = Arc::new(InlineSlab);
        let catalog_store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("catalog.img"), 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let catalog = Arc::new(TableEngine::new(
            catalog_store,
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let owners = Arc::new(Mutex::new(HashMap::new()));
        let locked_owners = Arc::new(AtomicBool::new(false));
        let foreign_writes = Arc::new(AtomicUsize::new(0));
        let stores: [Arc<Store>; 2] = std::array::from_fn(|idx| {
            Arc::new(
                Store::new(
                    Group::create_image(dir.path().join(format!("leader-{idx}.img")), 32 << 20)
                        .unwrap(),
                    Limits::default(),
                )
                .unwrap(),
            )
        });
        let gates: [Arc<WriteGate>; 2] = std::array::from_fn(|_| Arc::new(WriteGate::default()));
        let engines: [Arc<SqsEngine>; 2] = std::array::from_fn(|idx| {
            SqsEngine::open_with_router_and_clock(
                Arc::new(LeaderRouter {
                    leader_idx: idx,
                    store: stores[idx].clone(),
                    gate: gates[idx].clone(),
                    owners: owners.clone(),
                    locked_owners: locked_owners.clone(),
                    foreign_writes: foreign_writes.clone(),
                }),
                slab.clone(),
                catalog.clone(),
                catalog.clone(),
                SqsConfig::default(),
                Arc::new(ManualClock(AtomicU64::new(6_000_000))),
            )
        });

        let (ca_mat, ca) =
            CaAuthority::generate("Gamja-SplitLeader-Test-CA", model::time::now_secs()).unwrap();
        let ca_pem = ca_mat.cert_pem.into_bytes();
        let issue = |serial: u64, role: PeerRole, node: &str| {
            let kp = generate_keypair_and_pop(|_| b"split-leader-pop".to_vec()).unwrap();
            let dns = ["localhost".to_owned()];
            let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
            let signed = ca
                .sign_leaf(&LeafCertSpec {
                    serial,
                    role,
                    node_id: node,
                    dns_names: &dns,
                    ip_addrs: &ips,
                    pubkey_sec1: &kp.pubkey_sec1,
                    now_unix_secs: model::time::now_secs(),
                    ttl_secs: 3600,
                })
                .unwrap();
            (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
        };

        let mut servers = Vec::new();
        let mut addrs = Vec::new();
        for (idx, engine) in engines.iter().enumerate() {
            let (srv_cert, srv_key) =
                issue(10 + idx as u64, PeerRole::Agent, &format!("agent-{idx}"));
            let ext = sqs::SqsRpcExtension::new(engine.clone());
            let services = MultiplexServices::builder()
                .with_extension(&ext)
                .unwrap()
                .build();
            let mut cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            cfg.request_timeout = Duration::from_secs(10);
            let server = start_multiplex_tls(cfg, services, &srv_cert, &srv_key, &ca_pem).unwrap();
            addrs.push(server.address());
            servers.push(server);
        }

        let (cli_cert, cli_key) = issue(30, PeerRole::GatewayFunction, "gw-fn-split");
        let rep0 = ReplicaId([1; 16]);
        let rep1 = ReplicaId([2; 16]);
        let pool = AgentPool::new(
            vec![
                AgentEndpoint {
                    node_id: "agent-0".into(),
                    address: addrs[0],
                    is_primary: true,
                    ready: true,
                    replica_id: Some(rep0),
                },
                AgentEndpoint {
                    node_id: "agent-1".into(),
                    address: addrs[1],
                    is_primary: false,
                    ready: true,
                    replica_id: Some(rep1),
                },
            ],
            AgentPoolConfig::mtls(&ca_pem, &cli_cert, &cli_key).unwrap(),
        )
        .unwrap();
        pool.replace_group_leaders(
            1,
            &[
                ReplicaGroupRecord {
                    group_id: ReplicaGroupId([10; 16]),
                    leader_replica: rep0,
                    term: AuthorityTerm(1),
                    members: vec![rep0],
                    erasure: None,
                    last_promotion_ms: 1,
                    sub_quorum_fail_closed: false,
                },
                ReplicaGroupRecord {
                    group_id: ReplicaGroupId([20; 16]),
                    leader_replica: rep1,
                    term: AuthorityTerm(1),
                    members: vec![rep1],
                    erasure: None,
                    last_promotion_ms: 1,
                    sub_quorum_fail_closed: false,
                },
            ],
        )
        .unwrap();

        let sqs_client: Arc<dyn SqsPort> = Arc::new(pool.sqs_client().unwrap());
        let queue = SqsAsyncInvocationQueue::ensure(sqs_client.clone(), REGION)
            .await
            .unwrap();

        // Discover the destination owner (_gamja.function.async) via an actual routed write.
        queue
            .enqueue(sample_env("probe", "probe-fn", "probe-0"))
            .await
            .unwrap();
        let probe = queue.poll(1, 0, 30).await.unwrap().pop().unwrap();
        queue.ack(&probe.receipt_handle).await.unwrap();
        let async_pk =
            sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, FUNCTION_ASYNC_QUEUE_NAME);
        let dest_leader = *owners.lock().get(&async_pk).expect("async owner recorded");

        // Find an account namespace whose DLQ routes to the OTHER replica-group leader.
        let mut split_ns = None;
        for i in 0..64 {
            let candidate = format!("split-acct-{i}");
            let dlq_pk = sqs::catalog::SqsCatalog::queue_pk(
                SYSTEM_QUEUE_NAMESPACE,
                &function_account_dlq_queue_name(&candidate),
            );
            queue
                .enqueue_dead_letter(&candidate, failed(&candidate, "target", "cross-leader"))
                .await
                .unwrap();
            let dlq_leader = *owners.lock().get(&dlq_pk).expect("dlq owner recorded");
            if dlq_leader != dest_leader {
                split_ns = Some((candidate, dlq_leader, dlq_pk));
                break;
            }
            // Clean up same-leader candidate so all queues stay tidy.
            let moved = queue
                .redrive_dead_letters(&candidate, Some("target"), Some(1), None)
                .await
                .unwrap();
            assert_eq!(moved.redriven_count, Some(1));
            let d = queue.poll(1, 0, 30).await.unwrap().pop().unwrap();
            queue.ack(&d.receipt_handle).await.unwrap();
        }
        let (ns, src_leader, dlq_pk) =
            split_ns.expect("found account DLQ routed to separate leader from async queue");
        assert_ne!(src_leader, dest_leader);
        locked_owners.store(true, Ordering::SeqCst);

        // 1. Hold the destination write on `dest_leader` and verify the source claim stays held on
        //    `src_leader` until the destination owner decides; rejecting releases the source claim.
        let (entered, release) = gates[dest_leader].hold_next();
        gates[dest_leader].reject_once.store(true, Ordering::SeqCst);
        let q1 = queue.clone();
        let ns1 = ns.clone();
        let held = tokio::spawn(async move {
            q1.redrive_dead_letters(&ns1, Some("target"), Some(1), None)
                .await
        });
        entered.await.unwrap();
        // While destination write is held on dest_leader, another filtered redrive sees 0 available.
        let concurrent = queue
            .redrive_dead_letters(&ns, Some("target"), Some(1), None)
            .await
            .unwrap();
        assert_eq!(concurrent.redriven_count, Some(0));
        let (dlq_url, _) = queue.ensure_account_dlq(&ns).await.unwrap();
        let held_attrs = engines[src_leader]
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: dlq_url.clone(),
                attribute_names: vec![
                    "ApproximateNumberOfMessages".into(),
                    "ApproximateNumberOfMessagesNotVisible".into(),
                ],
            })
            .await
            .unwrap();
        assert_eq!(held_attrs.attributes["ApproximateNumberOfMessages"], "0");
        assert_eq!(
            held_attrs.attributes["ApproximateNumberOfMessagesNotVisible"],
            "1"
        );
        release.send(()).unwrap();
        assert!(held.await.unwrap().is_err());
        let released_attrs = engines[src_leader]
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: dlq_url,
                attribute_names: vec![
                    "ApproximateNumberOfMessages".into(),
                    "ApproximateNumberOfMessagesNotVisible".into(),
                ],
            })
            .await
            .unwrap();
        assert_eq!(
            released_attrs.attributes["ApproximateNumberOfMessages"],
            "1"
        );
        assert_eq!(
            released_attrs.attributes["ApproximateNumberOfMessagesNotVisible"],
            "0"
        );

        // 2. Successful filtered redrive transfers from src_leader to dest_leader with 0 foreign
        //    writes on either leader and exact 0 durable residual on both stores after ack.
        let moved = queue
            .redrive_dead_letters(&ns, Some("target"), Some(1), None)
            .await
            .unwrap();
        assert_eq!(moved.redriven_count, Some(1));
        assert_eq!(
            foreign_writes.load(Ordering::SeqCst),
            0,
            "filtered redrive must route every write to its owning replica-group leader"
        );
        let deliveries = queue.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "cross-leader");
        queue.ack(&deliveries[0].receipt_handle).await.unwrap();

        for (idx, pk) in [(src_leader, &dlq_pk), (dest_leader, &async_pk)] {
            let durable = CellDurableStore::new(stores[idx].clone(), slab.clone());
            let mut count = 0;
            durable
                .visit_queue_messages(
                    &queue_hash(&engines[idx].queue_storage_key(pk).unwrap()),
                    |_| {
                        count += 1;
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(count, 0, "leader {idx} queue {pk} has residual messages");
        }

        for engine in &engines {
            engine.shutdown().await;
        }
        for server in servers {
            server.shutdown().unwrap();
        }
    }

    macro_rules! delegate_unused_sqs_port_methods {
        () => {
            fn delete_queue<'a>(
                &'a self,
                _: &'a contracts::sqs::DeleteQueueReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn get_queue_attributes<'a>(
                &'a self,
                _: &'a contracts::sqs::GetQueueAttributesReq,
            ) -> SqsFuture<'a, contracts::sqs::GetQueueAttributesResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn list_queues<'a>(
                &'a self,
                _: &'a contracts::sqs::ListQueuesReq,
            ) -> SqsFuture<'a, contracts::sqs::ListQueuesResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn purge_queue<'a>(
                &'a self,
                _: &'a contracts::sqs::PurgeQueueReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn send_message_batch<'a>(
                &'a self,
                _: &'a contracts::sqs::SendMessageBatchReq,
            ) -> SqsFuture<'a, contracts::sqs::SendMessageBatchResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn delete_message_batch<'a>(
                &'a self,
                _: &'a contracts::sqs::DeleteMessageBatchReq,
            ) -> SqsFuture<'a, contracts::sqs::DeleteMessageBatchResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn change_message_visibility_batch<'a>(
                &'a self,
                _: &'a contracts::sqs::ChangeMessageVisibilityBatchReq,
            ) -> SqsFuture<'a, contracts::sqs::ChangeMessageVisibilityBatchResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn add_permission<'a>(
                &'a self,
                _: &'a contracts::sqs::AddPermissionReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn remove_permission<'a>(
                &'a self,
                _: &'a contracts::sqs::RemovePermissionReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn tag_queue<'a>(&'a self, _: &'a contracts::sqs::TagQueueReq) -> SqsFuture<'a, ()> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn untag_queue<'a>(
                &'a self,
                _: &'a contracts::sqs::UntagQueueReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn list_queue_tags<'a>(
                &'a self,
                _: &'a contracts::sqs::ListQueueTagsReq,
            ) -> SqsFuture<'a, contracts::sqs::ListQueueTagsResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn list_dead_letter_source_queues<'a>(
                &'a self,
                _: &'a contracts::sqs::ListDeadLetterSourceQueuesReq,
            ) -> SqsFuture<'a, contracts::sqs::ListDeadLetterSourceQueuesResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn cancel_message_move_task<'a>(
                &'a self,
                _: &'a contracts::sqs::CancelMessageMoveTaskReq,
            ) -> SqsFuture<'a, contracts::sqs::CancelMessageMoveTaskResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn list_message_move_tasks<'a>(
                &'a self,
                _: &'a contracts::sqs::ListMessageMoveTasksReq,
            ) -> SqsFuture<'a, contracts::sqs::ListMessageMoveTasksResp> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
            fn get_queue_authz_info<'a>(
                &'a self,
                _: &'a str,
            ) -> SqsFuture<'a, contracts::sqs::QueueAuthzInfo> {
                Box::pin(async { Err(SqsError::internal("unused")) })
            }
        };
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn filtered_redrive_retry_is_idempotent_after_lost_destination_ack_and_failed_source_delete()
     {
        struct FaultInjectingSqs {
            inner: Arc<SqsEngine>,
            source_url: Mutex<Option<String>>,
            drop_next_dest_ack: AtomicBool,
            fail_next_source_delete: AtomicBool,
        }

        impl SqsPort for FaultInjectingSqs {
            fn create_queue<'a>(
                &'a self,
                req: &'a CreateQueueReq,
            ) -> SqsFuture<'a, CreateQueueResp> {
                self.inner.create_queue(req)
            }
            fn get_queue_url<'a>(
                &'a self,
                req: &'a GetQueueUrlReq,
            ) -> SqsFuture<'a, GetQueueUrlResp> {
                self.inner.get_queue_url(req)
            }
            fn set_queue_attributes<'a>(
                &'a self,
                req: &'a SetQueueAttributesReq,
            ) -> SqsFuture<'a, ()> {
                self.inner.set_queue_attributes(req)
            }
            fn send_message<'a>(
                &'a self,
                req: &'a SendMessageReq,
            ) -> SqsFuture<'a, SendMessageResp> {
                self.inner.send_message(req)
            }
            fn send_redriven_message<'a>(
                &'a self,
                req: &'a SendRedrivenMessageReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async move {
                    self.inner.send_redriven_message(req).await?;
                    if self.drop_next_dest_ack.swap(false, Ordering::SeqCst) {
                        return Err(SqsError::internal(
                            "injected lost destination acknowledgment after commit",
                        ));
                    }
                    Ok(())
                })
            }
            fn receive_message<'a>(
                &'a self,
                req: &'a ReceiveMessageReq,
            ) -> SqsFuture<'a, ReceiveMessageResp> {
                self.inner.receive_message(req)
            }
            fn peek_messages<'a>(
                &'a self,
                req: &'a PeekMessagesReq,
            ) -> SqsFuture<'a, PeekMessagesResp> {
                self.inner.peek_messages(req)
            }
            fn claim_message_by_cursor<'a>(
                &'a self,
                req: &'a ClaimMessageByCursorReq,
            ) -> SqsFuture<'a, ClaimMessageByCursorResp> {
                self.inner.claim_message_by_cursor(req)
            }
            fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
                Box::pin(async move {
                    let is_source = self
                        .source_url
                        .lock()
                        .as_deref()
                        .is_some_and(|u| u == req.queue_url);
                    if is_source && self.fail_next_source_delete.swap(false, Ordering::SeqCst) {
                        return Err(SqsError::internal(
                            "injected source delete failure after destination commit",
                        ));
                    }
                    self.inner.delete_message(req).await
                })
            }
            fn change_message_visibility<'a>(
                &'a self,
                req: &'a ChangeMessageVisibilityReq,
            ) -> SqsFuture<'a, ()> {
                self.inner.change_message_visibility(req)
            }
            fn start_message_move_task<'a>(
                &'a self,
                req: &'a StartMessageMoveTaskReq,
            ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
                self.inner.start_message_move_task(req)
            }
            delegate_unused_sqs_port_methods!();
        }

        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(7_000_000)));
        let (engine, router) = open(dir.path(), clock.clone());
        let ns = "retry-safety";
        let dlq_name = function_account_dlq_queue_name(ns);
        let proxy = Arc::new(FaultInjectingSqs {
            inner: engine.clone(),
            source_url: Mutex::new(None),
            drop_next_dest_ack: AtomicBool::new(false),
            fail_next_source_delete: AtomicBool::new(false),
        });
        let queue = SqsAsyncInvocationQueue::ensure(proxy.clone(), REGION)
            .await
            .unwrap();
        let (dlq_url, dlq_arn) = queue.ensure_account_dlq(ns).await.unwrap();
        *proxy.source_url.lock() = Some(dlq_url.clone());

        let durable_count = |name: &str| {
            let pk = sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, name);
            let pk = engine.queue_storage_key(&pk).unwrap();
            let (store, _) = router.open_queue_handles(pk.as_bytes()).unwrap();
            let durable = CellDurableStore::new(store, Arc::new(InlineSlab));
            let mut count = 0usize;
            durable
                .visit_queue_messages(&queue_hash(&pk), |_| {
                    count += 1;
                    Ok(())
                })
                .unwrap();
            count
        };

        // 1. Lost destination acknowledgment: destination commits durably, caller receives an
        //    error and releases the source claim; retrying commits zero duplicates and finalizes.
        queue
            .enqueue_dead_letter(ns, failed(ns, "target", "lost-dest-ack"))
            .await
            .unwrap();
        proxy.drop_next_dest_ack.store(true, Ordering::SeqCst);
        assert!(
            queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .is_err(),
            "lost destination acknowledgment must fail instead of reporting a completed move"
        );
        assert_eq!(durable_count(&dlq_name), 1);
        assert_eq!(durable_count(FUNCTION_ASYNC_QUEUE_NAME), 1);

        let retried = queue
            .redrive_dead_letters(ns, Some("target"), Some(1), None)
            .await
            .unwrap();
        assert_eq!(retried.redriven_count, Some(1));
        assert_empty(&engine, &router, &dlq_name);
        assert_eq!(
            durable_count(FUNCTION_ASYNC_QUEUE_NAME),
            1,
            "retrying after lost destination ack must deduplicate via durable transfer identity"
        );
        let deliveries = queue.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "lost-dest-ack");
        queue.ack(&deliveries[0].receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);

        // 2. Failed source delete after a committed destination send: must return Err (never
        //    report a completed move), and retrying filtered redrive must deduplicate and delete.
        queue
            .enqueue_dead_letter(ns, failed(ns, "target", "failed-source-delete"))
            .await
            .unwrap();
        proxy.fail_next_source_delete.store(true, Ordering::SeqCst);
        assert!(
            queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .is_err(),
            "failed source delete must fail instead of reporting a completed move"
        );
        assert_eq!(durable_count(&dlq_name), 1);
        assert_eq!(durable_count(FUNCTION_ASYNC_QUEUE_NAME), 1);

        // Move past the destination's 24h retention while the 14d DLQ row is still retryable.
        clock.advance(86_401_000);
        assert!(queue.poll(10, 0, 30).await.unwrap().is_empty());
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        assert_eq!(durable_count(&dlq_name), 1);

        let retried = queue
            .redrive_dead_letters(ns, Some("target"), Some(1), None)
            .await
            .unwrap();
        assert_eq!(retried.redriven_count, Some(1));
        assert_empty(&engine, &router, &dlq_name);
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);

        // 3. Failed source delete followed by unfiltered StartMessageMoveTask: shares the same
        //    durable transfer identity, so unfiltered redrive finalizes with zero duplicates.
        queue
            .enqueue_dead_letter(ns, failed(ns, "target", "failed-del-unfiltered"))
            .await
            .unwrap();
        proxy.fail_next_source_delete.store(true, Ordering::SeqCst);
        assert!(
            queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .is_err()
        );
        assert_eq!(durable_count(&dlq_name), 1);
        assert_eq!(durable_count(FUNCTION_ASYNC_QUEUE_NAME), 1);

        let task_handle = queue
            .redrive_dead_letters(ns, None, None, None)
            .await
            .unwrap()
            .task_handle
            .expect("unfiltered redrive starts move task");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let tasks = engine
                    .list_message_move_tasks(&ListMessageMoveTasksReq {
                        source_arn: dlq_arn.clone(),
                        max_results: Some(10),
                    })
                    .await
                    .unwrap();
                let info = tasks
                    .results
                    .iter()
                    .find(|t| t.task_handle.as_deref() == Some(task_handle.as_str()))
                    .expect("move task listed");
                if info.status == "COMPLETED" {
                    assert_eq!(info.approximate_number_of_messages_moved, 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_empty(&engine, &router, &dlq_name);
        let deliveries = queue.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "failed-del-unfiltered");
        queue.ack(&deliveries[0].receipt_handle).await.unwrap();
        assert_empty(&engine, &router, FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn external_move_claim_recovers_across_source_leader_promotion_during_held_destination_write()
     {
        struct GatedMirroredPort {
            inner: MirroredPort,
            gate: Option<Arc<WriteGate>>,
        }
        impl KvDurabilityPort for GatedMirroredPort {
            fn before_write(&self, scope_id: u64) -> Result<()> {
                if let Some(ref gate) = self.gate {
                    gate.before_write(scope_id)?;
                }
                self.inner.before_write(scope_id)
            }
            fn after_commit(&self, scope_id: u64, gen_num: u64) -> Result<()> {
                if let Some(ref gate) = self.gate {
                    gate.after_commit(scope_id, gen_num)?;
                }
                self.inner.after_commit(scope_id, gen_num)
            }
            fn commit_kv_ops(&self, scope_id: u64, encoded: &[u8]) -> Result<bool> {
                self.inner.commit_kv_ops(scope_id, encoded)
            }
            fn commit_conditional_kv_ops(
                &self,
                scope_id: u64,
                encoded: &[u8],
            ) -> Result<contracts::storage::KvCommitStatus> {
                self.inner.commit_conditional_kv_ops(scope_id, encoded)
            }
        }

        struct GatedMirroredRouter {
            shards: [Arc<MirroredShard>; 4],
            active: Arc<std::sync::atomic::AtomicUsize>,
            replica: usize,
            dest_gate: Option<Arc<WriteGate>>,
        }
        impl SqsStoreRouter for GatedMirroredRouter {
            fn open_queue_handles(
                &self,
                key: &[u8],
            ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
                let key_str = std::str::from_utf8(key).unwrap();
                let hash = queue_hash(key_str);
                let shard = self.shards[usize::from(hash[0]) % self.shards.len()].clone();
                let store = shard.replicas[self.replica].clone();
                let gate = (key_str.split_once('#').unwrap().0
                    == sqs::catalog::SqsCatalog::queue_pk(
                        SYSTEM_QUEUE_NAMESPACE,
                        FUNCTION_ASYNC_QUEUE_NAME,
                    ))
                .then(|| self.dest_gate.clone())
                .flatten();
                Ok((
                    store,
                    Arc::new(GatedMirroredPort {
                        inner: MirroredPort {
                            shard,
                            active: self.active.clone(),
                            replica: self.replica,
                        },
                        gate,
                    }),
                ))
            }
        }

        struct FailoverRoutingSqs {
            active_engine: Mutex<Arc<SqsEngine>>,
            captured_receipt: Mutex<Option<String>>,
            release_results: Mutex<Vec<bool>>,
        }
        impl FailoverRoutingSqs {
            fn current(&self) -> Arc<SqsEngine> {
                self.active_engine.lock().clone()
            }
        }
        impl SqsPort for FailoverRoutingSqs {
            fn create_queue<'a>(
                &'a self,
                req: &'a CreateQueueReq,
            ) -> SqsFuture<'a, CreateQueueResp> {
                Box::pin(async move { self.current().create_queue(req).await })
            }
            fn get_queue_url<'a>(
                &'a self,
                req: &'a GetQueueUrlReq,
            ) -> SqsFuture<'a, GetQueueUrlResp> {
                Box::pin(async move { self.current().get_queue_url(req).await })
            }
            fn set_queue_attributes<'a>(
                &'a self,
                req: &'a SetQueueAttributesReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async move { self.current().set_queue_attributes(req).await })
            }
            fn send_message<'a>(
                &'a self,
                req: &'a SendMessageReq,
            ) -> SqsFuture<'a, SendMessageResp> {
                Box::pin(async move { self.current().send_message(req).await })
            }
            fn send_redriven_message<'a>(
                &'a self,
                req: &'a SendRedrivenMessageReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async move { self.current().send_redriven_message(req).await })
            }
            fn receive_message<'a>(
                &'a self,
                req: &'a ReceiveMessageReq,
            ) -> SqsFuture<'a, ReceiveMessageResp> {
                Box::pin(async move { self.current().receive_message(req).await })
            }
            fn peek_messages<'a>(
                &'a self,
                req: &'a PeekMessagesReq,
            ) -> SqsFuture<'a, PeekMessagesResp> {
                Box::pin(async move { self.current().peek_messages(req).await })
            }
            fn claim_message_by_cursor<'a>(
                &'a self,
                req: &'a ClaimMessageByCursorReq,
            ) -> SqsFuture<'a, ClaimMessageByCursorResp> {
                Box::pin(async move {
                    let resp = self.current().claim_message_by_cursor(req).await?;
                    if let Some(ref msg) = resp.message {
                        *self.captured_receipt.lock() = Some(msg.receipt_handle.clone());
                    }
                    Ok(resp)
                })
            }
            fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
                Box::pin(async move { self.current().delete_message(req).await })
            }
            fn change_message_visibility<'a>(
                &'a self,
                req: &'a ChangeMessageVisibilityReq,
            ) -> SqsFuture<'a, ()> {
                Box::pin(async move {
                    let res = self.current().change_message_visibility(req).await;
                    if req.visibility_timeout == 0 {
                        self.release_results.lock().push(res.is_ok());
                    }
                    res
                })
            }
            fn start_message_move_task<'a>(
                &'a self,
                req: &'a StartMessageMoveTaskReq,
            ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
                Box::pin(async move { self.current().start_message_move_task(req).await })
            }
            delegate_unused_sqs_port_methods!();
        }

        let dir = tempfile::tempdir().unwrap();
        let open_store = |name: &str| {
            Arc::new(
                Store::new(
                    Group::create_image(dir.path().join(name), 32 << 20).unwrap(),
                    Limits::default(),
                )
                .unwrap(),
            )
        };
        let shards = std::array::from_fn(|shard| {
            Arc::new(MirroredShard {
                replicas: std::array::from_fn(|replica| {
                    open_store(&format!("claim-shard-{shard}-replica-{replica}.img"))
                }),
                order: Mutex::new(()),
            })
        });
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dest_gate = Arc::new(WriteGate::default());
        let slab: Arc<dyn SlabPort> = Arc::new(InlineSlab);
        let catalog = Arc::new(TableEngine::new(
            open_store("catalog.img"),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let clock = Arc::new(ManualClock(AtomicU64::new(8_000_000)));
        let engine_for = |replica, gate: Option<Arc<WriteGate>>| {
            SqsEngine::open_with_router_and_clock(
                Arc::new(GatedMirroredRouter {
                    shards: shards.clone(),
                    active: active.clone(),
                    replica,
                    dest_gate: gate,
                }),
                slab.clone(),
                catalog.clone(),
                catalog.clone(),
                SqsConfig::default(),
                clock.clone(),
            )
        };

        let primary = engine_for(0, Some(dest_gate.clone()));
        let routing = Arc::new(FailoverRoutingSqs {
            active_engine: Mutex::new(primary.clone()),
            captured_receipt: Mutex::new(None),
            release_results: Mutex::new(Vec::new()),
        });
        let queue = SqsAsyncInvocationQueue::ensure(routing.clone(), REGION)
            .await
            .unwrap();
        let ns = "claim-failover";
        let (dlq_url, dlq_arn) = queue.ensure_account_dlq(ns).await.unwrap();
        queue
            .enqueue_dead_letter(ns, failed(ns, "target", "promoted-claim"))
            .await
            .unwrap();

        // 1. Hold destination write and arm rejection; claim commits on primary (replica 0) and
        //    replicates to replica 1 before blocking at the destination write gate.
        let (entered, release) = dest_gate.hold_next();
        dest_gate.reject_once.store(true, Ordering::SeqCst);
        let held_queue = queue.clone();
        let held_redrive = tokio::spawn(async move {
            held_queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
        });
        entered.await.unwrap();
        let claimed_receipt = routing
            .captured_receipt
            .lock()
            .clone()
            .expect("source claim receipt captured before destination write");

        // 2. Promote source leader from replica 0 to replica 1 while the destination write is held.
        active.store(1, Ordering::SeqCst);
        let promoted = engine_for(1, None);
        *routing.active_engine.lock() = promoted.clone();

        // 3. Promoted source leader must recover the pending external claim as Inflight (not
        //    Delayed) with its persisted fenced receipt generation, allowing renewal to succeed.
        let attrs = promoted
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: dlq_url.clone(),
                attribute_names: vec!["All".into()],
            })
            .await
            .unwrap()
            .attributes;
        assert_eq!(attrs["ApproximateNumberOfMessages"], "0");
        assert_eq!(attrs["ApproximateNumberOfMessagesNotVisible"], "1");
        assert_eq!(attrs["ApproximateNumberOfMessagesDelayed"], "0");

        clock.advance(15_000);
        promoted
            .change_message_visibility(&ChangeMessageVisibilityReq {
                execution: None,
                queue_url: dlq_url.clone(),
                receipt_handle: claimed_receipt.clone(),
                visibility_timeout: 30,
            })
            .await
            .expect("renewing recovered external claim on promoted leader must succeed");

        // Advancing past the original 30s deadline (now +35s < renewed +45s) keeps claim active.
        clock.advance(20_000);
        promoted.drive_wheel_once();

        // 4. An unfiltered StartMessageMoveTask on the promoted source leader must stay RUNNING
        //    and wait for the recovered external claim instead of completing early.
        let task_handle = queue
            .redrive_dead_letters(ns, None, None, None)
            .await
            .unwrap()
            .task_handle
            .expect("unfiltered redrive starts move task");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let tasks = promoted
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq_arn.clone(),
                max_results: Some(10),
            })
            .await
            .unwrap();
        assert_eq!(
            tasks
                .results
                .iter()
                .find(|t| t.task_handle.as_deref() == Some(task_handle.as_str()))
                .expect("move task listed")
                .status,
            "RUNNING",
            "unfiltered move task on promoted leader must wait for recovered external claim"
        );

        // 5. Release the held destination write (which rejects it): filtered redrive releases the
        //    recovered claim on the promoted source leader, waking the waiting move task to move
        //    the message once.
        release.send(()).unwrap();
        assert!(held_redrive.await.unwrap().is_err());
        assert_eq!(
            *routing.release_results.lock(),
            vec![true],
            "releasing recovered claim on promoted leader after destination rejection must succeed"
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let tasks = promoted
                    .list_message_move_tasks(&ListMessageMoveTasksReq {
                        source_arn: dlq_arn.clone(),
                        max_results: Some(10),
                    })
                    .await
                    .unwrap();
                let info = tasks
                    .results
                    .iter()
                    .find(|t| t.task_handle.as_deref() == Some(task_handle.as_str()))
                    .expect("move task listed");
                if info.status == "COMPLETED" {
                    assert_eq!(info.approximate_number_of_messages_moved, 1);
                    break;
                }
                assert_eq!(info.status, "RUNNING");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let deliveries = queue.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, "promoted-claim");
        queue.ack(&deliveries[0].receipt_handle).await.unwrap();

        // 6. Exact zero-residual check across both replicas for both source DLQ and destination.
        for replica in 0..2 {
            let router = MirroredRouter {
                shards: shards.clone(),
                active: active.clone(),
                replica,
            };
            for name in [
                FUNCTION_ASYNC_QUEUE_NAME,
                &function_account_dlq_queue_name(ns),
            ] {
                let pk = sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, name);
                let pk = promoted.queue_storage_key(&pk).unwrap();
                let (store, _) = router.open_queue_handles(pk.as_bytes()).unwrap();
                let durable = CellDurableStore::new(store, slab.clone());
                let mut count = 0;
                durable
                    .visit_queue_messages(&queue_hash(&pk), |_| {
                        count += 1;
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(count, 0, "replica {replica}, queue {name}");
            }
        }

        primary.shutdown().await;
        promoted.shutdown().await;
    }
}
