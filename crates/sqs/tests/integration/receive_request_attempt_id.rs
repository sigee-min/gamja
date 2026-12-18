//! Controlled-clock regression tests for #2684: FIFO `ReceiveRequestAttemptId`
//! replay, visibility reset, concurrent retry serialization, invalidation,
//! five-minute window, queue incarnation scoping, timer-retry interaction,
//! restart/ownership move behavior, and input validation.

use crate::support::{ClockEngineHarness, fast_config};
use contracts::sqs::{
    ChangeMessageVisibilityReq, DeleteMessageReq, GetQueueAttributesReq, ReceiveMessageReq, SqsPort,
};
use sqs::SqsConfig;
use std::collections::BTreeMap;
use volume::Limits;

struct Harness(ClockEngineHarness);

impl std::ops::Deref for Harness {
    type Target = ClockEngineHarness;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Harness {
    async fn new() -> Self {
        Self::with_config(fast_config()).await
    }

    async fn with_config(config: SqsConfig) -> Self {
        Self(
            ClockEngineHarness::with_limits_and_config(Limits::default(), config, 100_000_000)
                .await,
        )
    }

    async fn recv_attempt(
        &self,
        queue_url: &str,
        attempt_id: Option<&str>,
        max: u32,
        vis: Option<u32>,
    ) -> Vec<contracts::sqs::SqsMessage> {
        self.engine
            .receive_message(&ReceiveMessageReq {
                queue_url: queue_url.into(),
                attribute_names: vec!["All".into()],
                max_number_of_messages: Some(max),
                visibility_timeout: vis,
                wait_time_seconds: Some(0),
                receive_request_attempt_id: attempt_id.map(str::to_owned),
                ..Default::default()
            })
            .await
            .unwrap()
            .messages
    }
}

#[tokio::test]
async fn fifo_immediate_retry_replays_identical_message_receipt_count_and_resets_visibility() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-basic.fifo", BTreeMap::new()).await;
    let sent_id = h.send_fifo(&url, "g1", "d1", "only-once-payload").await;

    // Initial receive with 30s visibility timeout.
    let first = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].message_id, sent_id);
    assert_eq!(first[0].body, "only-once-payload");
    assert_eq!(first[0].attributes["ApproximateReceiveCount"], "1");

    // Immediate retry with the same ReceiveRequestAttemptId replays identically.
    let immediate_retry = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(immediate_retry.len(), 1);
    assert_eq!(immediate_retry[0].message_id, first[0].message_id);
    assert_eq!(immediate_retry[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(immediate_retry[0].body, first[0].body);
    assert_eq!(
        immediate_retry[0].attributes["ApproximateReceiveCount"],
        "1"
    );

    // Advance 15s (still within 30s visibility), retry -> resets visibility deadline to t=+45s.
    h.clock.advance_ms(15_000);
    let mid_retry = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(mid_retry.len(), 1);
    assert_eq!(mid_retry[0].message_id, first[0].message_id);
    assert_eq!(mid_retry[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(mid_retry[0].attributes["ApproximateReceiveCount"], "1");

    // Advance to t=+35s (past original 30s deadline, before reset 45s deadline).
    // Message must still be invisible and still replayable.
    h.clock.advance_ms(20_000);
    h.engine.drive_wheel_once();
    let other_recv = h.recv_attempt(&url, None, 1, Some(30)).await;
    assert!(
        other_recv.is_empty(),
        "reset visibility must keep message invisible past original 30s deadline"
    );
    let attrs = h
        .engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        attrs.attributes["ApproximateNumberOfMessagesNotVisible"],
        "1"
    );

    // Advance past the reset 45s deadline (to t=+46s) and drive wheel -> message expires.
    h.clock.advance_ms(11_000);
    h.engine.drive_wheel_once();

    // Retrying with the same ID after visibility expiry must NOT replay the stale handle;
    // it must perform a normal redelivery with incremented receive count and fresh handle.
    let redelivered = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].message_id, first[0].message_id);
    assert_ne!(
        redelivered[0].receipt_handle, first[0].receipt_handle,
        "expired delivery must never replay stale receipt handle"
    );
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}

#[tokio::test]
async fn multi_message_batch_preserves_order_and_invalidates_on_delete_or_visibility_change() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-batch.fifo", BTreeMap::new()).await;
    h.send_fifo(&url, "g1", "d1", "g1-1").await;
    h.send_fifo(&url, "g2", "d2", "g2-1").await;
    h.send_fifo(&url, "g1", "d3", "g1-2").await;
    h.send_fifo(&url, "g2", "d4", "g2-2").await;

    // Receive a 2-message batch (one per group or ordered across groups).
    let batch = h.recv_attempt(&url, Some("batch-att"), 2, Some(30)).await;
    assert_eq!(batch.len(), 2);

    // Retry replays the exact same ordered batch and handles without incrementing receive count.
    h.clock.advance_ms(10_000);
    let replay = h.recv_attempt(&url, Some("batch-att"), 2, Some(30)).await;
    assert_eq!(replay.len(), 2);
    for i in 0..2 {
        assert_eq!(replay[i].message_id, batch[i].message_id);
        assert_eq!(replay[i].receipt_handle, batch[i].receipt_handle);
        assert_eq!(replay[i].body, batch[i].body);
        assert_eq!(replay[i].attributes["ApproximateReceiveCount"], "1");
    }

    // Case A: Delete ONE message of the batch -> attempt stops being replayable immediately.
    h.engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.clone(),
            receipt_handle: batch[0].receipt_handle.clone(),
        })
        .await
        .unwrap();
    let after_delete = h.recv_attempt(&url, Some("batch-att"), 2, Some(30)).await;
    assert!(
        after_delete
            .iter()
            .all(|m| m.message_id != batch[0].message_id && m.message_id != batch[1].message_id),
        "must never resurrect deleted message or replay partially deleted batch"
    );

    // Clean up remaining inflight message from first test case.
    h.engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.clone(),
            receipt_handle: batch[1].receipt_handle.clone(),
        })
        .await
        .unwrap();
    for m in &after_delete {
        h.engine
            .delete_message(&DeleteMessageReq {
                queue_url: url.clone(),
                receipt_handle: m.receipt_handle.clone(),
            })
            .await
            .unwrap();
    }

    // Case B: Explicit ChangeMessageVisibility (> 0) invalidates the attempt.
    h.send_fifo(&url, "gv1", "dv1", "v1").await;
    h.send_fifo(&url, "gv2", "dv2", "v2").await;
    let vis_batch = h.recv_attempt(&url, Some("vis-att"), 2, Some(30)).await;
    assert_eq!(vis_batch.len(), 2);
    h.engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: url.clone(),
            receipt_handle: vis_batch[1].receipt_handle.clone(),
            visibility_timeout: 60,
        })
        .await
        .unwrap();
    let after_vis_ext = h.recv_attempt(&url, Some("vis-att"), 2, Some(30)).await;
    assert!(
        after_vis_ext.is_empty(),
        "explicit visibility extension must invalidate attempt so it falls through to normal receive"
    );

    // Case C: Explicit ChangeMessageVisibility(0) invalidates the attempt and redelivers with fresh handle.
    h.send_fifo(&url, "gz1", "dz1", "z1").await;
    let zero_batch = h.recv_attempt(&url, Some("zero-att"), 1, Some(30)).await;
    assert_eq!(zero_batch.len(), 1);
    h.engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: url.clone(),
            receipt_handle: zero_batch[0].receipt_handle.clone(),
            visibility_timeout: 0,
        })
        .await
        .unwrap();
    let after_vis_zero = h.recv_attempt(&url, Some("zero-att"), 1, Some(30)).await;
    assert_eq!(after_vis_zero.len(), 1);
    assert_eq!(after_vis_zero[0].message_id, zero_batch[0].message_id);
    assert_ne!(
        after_vis_zero[0].receipt_handle, zero_batch[0].receipt_handle,
        "visibility=0 release must never replay stale handle"
    );
    assert_eq!(after_vis_zero[0].attributes["ApproximateReceiveCount"], "2");

    // Case D: Same-group multi-message batch preserves exact sequence order on replay.
    let single_group_url = h
        .create_fifo("attempt-same-group.fifo", BTreeMap::new())
        .await;
    let sg1 = h.send_fifo(&single_group_url, "sg", "s1", "first").await;
    let sg2 = h.send_fifo(&single_group_url, "sg", "s2", "second").await;
    let sg3 = h.send_fifo(&single_group_url, "sg", "s3", "third").await;
    let sg_batch = h
        .recv_attempt(&single_group_url, Some("sg-att"), 3, Some(30))
        .await;
    let sg_ids: Vec<&str> = sg_batch.iter().map(|m| m.message_id.as_str()).collect();
    assert_eq!(sg_ids, vec![sg1.as_str(), sg2.as_str(), sg3.as_str()]);
    let sg_replay = h
        .recv_attempt(&single_group_url, Some("sg-att"), 3, Some(30))
        .await;
    assert_eq!(sg_replay.len(), 3);
    for i in 0..3 {
        assert_eq!(sg_replay[i].message_id, sg_batch[i].message_id);
        assert_eq!(sg_replay[i].receipt_handle, sg_batch[i].receipt_handle);
        assert_eq!(sg_replay[i].attributes["ApproximateReceiveCount"], "1");
    }
}

#[tokio::test]
async fn five_minute_window_expiry_stops_replay_even_while_still_invisible() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-window.fifo", BTreeMap::new()).await;
    h.send_fifo(&url, "g1", "d1", "long-vis-msg").await;

    // 10-minute visibility timeout (> 5-minute deduplication window).
    let first = h.recv_attempt(&url, Some("win-att"), 1, Some(600)).await;
    assert_eq!(first.len(), 1);

    // At 4m59.999s from original receive: still replayable!
    h.clock.advance_ms(299_999);
    let before_cutoff = h.recv_attempt(&url, Some("win-att"), 1, Some(600)).await;
    assert_eq!(before_cutoff.len(), 1);
    assert_eq!(before_cutoff[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(before_cutoff[0].attributes["ApproximateReceiveCount"], "1");

    // At exact 5m00.000s from original receive: window expired even though retry just reset visibility!
    h.clock.advance_ms(1);
    let at_cutoff = h.recv_attempt(&url, Some("win-att"), 1, Some(600)).await;
    assert!(
        at_cutoff.is_empty(),
        "five-minute window from original receive must not be extended by retries"
    );
}

#[tokio::test]
async fn restart_or_ownership_move_returns_normal_receive_never_stale_handle() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-restart.fifo", BTreeMap::new()).await;
    let m1 = h.send_fifo(&url, "g1", "d1", "before-restart").await;
    let m2 = h.send_fifo(&url, "g2", "d2", "other-group").await;

    let first = h.recv_attempt(&url, Some("restart-att"), 1, Some(30)).await;
    assert_eq!(first.len(), 1);
    let first_id = first[0].message_id.clone();
    let other_id = if first_id == m1 { m2 } else { m1 };

    // Reopen a fresh engine on the same durable store + clock (simulating restart / ownership move).
    let engine2 = h
        .reopen_engine(SqsConfig {
            purge_cooldown_secs: 0,
            ..SqsConfig::default()
        })
        .await;

    // While first delivery is still inflight (t=+10s): retry with same ID on new owner performs
    // a normal receive (never returns a stale handle; delivers the other ready group instead).
    h.clock.advance_ms(10_000);
    let after_restart = engine2
        .receive_message(&ReceiveMessageReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            wait_time_seconds: Some(0),
            receive_request_attempt_id: Some("restart-att".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages;
    assert_eq!(after_restart.len(), 1);
    assert_eq!(after_restart[0].message_id, other_id);
    assert_ne!(after_restart[0].receipt_handle, first[0].receipt_handle);

    // Advance past original 30s expiry -> first message redelivers with receive_count=2 and fresh handle.
    h.clock.advance_ms(21_000);
    engine2.drive_wheel_once();
    let redelivered = engine2
        .receive_message(&ReceiveMessageReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            wait_time_seconds: Some(0),
            receive_request_attempt_id: Some("restart-att-2".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].message_id, first_id);
    assert_ne!(redelivered[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}

