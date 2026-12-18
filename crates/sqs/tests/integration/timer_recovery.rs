//! Controlled-clock regression tests for #2683: recovering due SQS timers
//! (`VisibilityExpire`, `DelayPromote`, `CellRefill`) after transient catalog,
//! runtime-open, and storage failures without stalling FIFO groups or
//! double-redriving to DLQs.

use crate::support::{ClockEngineHarness, fast_config};
use contracts::sqs::{
    DeleteMessageReq, GetQueueAttributesReq,
    ReceiveMessageReq, SendMessageReq, SqsPort,
};
use sqs::SqsConfig;
use std::{collections::BTreeMap, sync::Arc};
use volume::Limits;

struct TestFixture(ClockEngineHarness);

impl std::ops::Deref for TestFixture {
    type Target = ClockEngineHarness;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TestFixture {
    async fn new(cell_store_limits: Limits) -> Self {
        Self::with_config(cell_store_limits, fast_config()).await
    }

    async fn with_config(cell_store_limits: Limits, config: SqsConfig) -> Self {
        Self(
            ClockEngineHarness::with_limits_and_config(cell_store_limits, config, 10_000_000).await,
        )
    }

    async fn create_queue(&self, name: &str, attrs: BTreeMap<String, String>) -> (String, String) {
        let resp = self.0.create_queue(name, attrs).await;
        (resp.queue_url, resp.queue_arn)
    }

    async fn receive_now(
        &self,
        url: &str,
        max: u32,
        vis_secs: u32,
    ) -> Vec<contracts::sqs::SqsMessage> {
        self.engine
            .receive_message(&ReceiveMessageReq {
                queue_url: url.into(),
                max_number_of_messages: Some(max),
                visibility_timeout: Some(vis_secs),
                wait_time_seconds: Some(0),
                attribute_names: vec!["ApproximateReceiveCount".into()],
                ..Default::default()
            })
            .await
            .unwrap()
            .messages
    }
}

#[tokio::test]
async fn fifo_visibility_timeout_recovers_after_storage_access_failure_without_double_redrive() {
    let fx = TestFixture::new(Limits::default()).await;
    let restricted = fx.extra_store(
        "restricted-dlq-src.img",
        Limits {
            max_read_views: 1,
            ..Limits::default()
        },
    );
    fx.router
        .route_queue_prefix("fifo-dlq-src.fifo", Arc::clone(&restricted));

    let mut dlq_attrs = BTreeMap::new();
    dlq_attrs.insert("FifoQueue".into(), "true".into());
    let (dlq_url, dlq_arn) = fx.create_queue("fifo-dlq.fifo", dlq_attrs).await;

    let mut src_attrs = BTreeMap::new();
    src_attrs.insert("FifoQueue".into(), "true".into());
    src_attrs.insert(
        "RedrivePolicy".into(),
        serde_json::json!({
            "deadLetterTargetArn": dlq_arn,
            "maxReceiveCount": 2
        })
        .to_string(),
    );
    let (src_url, _) = fx.create_queue("fifo-dlq-src.fifo", src_attrs).await;

    fx.send_fifo(&src_url, "g1", "d1", "poison-head").await;
    fx.send_fifo(&src_url, "g1", "d2", "healthy-tail").await;

    // Receive #1 -> expire normally -> Receive #2 (reaches maxReceiveCount = 2).
    let r1 = fx.receive_now(&src_url, 1, 30).await;
    assert_eq!(r1[0].body, "poison-head");
    fx.clock.advance_ms(31_000);
    fx.engine.drive_wheel_once();

    let r2 = fx.receive_now(&src_url, 1, 30).await;
    assert_eq!(r2[0].body, "poison-head");
    assert_eq!(r2[0].attributes["ApproximateReceiveCount"], "2");

    // Advance past second visibility timeout while exhausting the store's read-view limit.
    fx.clock.advance_ms(31_000);
    let pin = restricted.snapshot().unwrap();
    fx.engine.drive_wheel_once();
    drop(pin);

    // Recover on the retry tick and drive additional ticks to prove no double-redrive.
    fx.clock.advance_ms(50);
    fx.engine.drive_wheel_once();
    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();

    // DLQ must contain exactly one copy of poison-head.
    let dlq_msgs = fx.receive_now(&dlq_url, 10, 30).await;
    assert_eq!(dlq_msgs.len(), 1);
    assert_eq!(dlq_msgs[0].body, "poison-head");

    // Source FIFO group g1 must now unblock and deliver healthy-tail.
    let next_src = fx.receive_now(&src_url, 10, 30).await;
    assert_eq!(next_src.len(), 1);
    assert_eq!(next_src[0].body, "healthy-tail");
}

#[tokio::test]
async fn delay_promote_recovers_after_catalog_failure_and_wakes_receiver() {
    let fx = TestFixture::new(Limits::default()).await;
    let (url, _) = fx.create_queue("delayed-recover", BTreeMap::new()).await;

    fx.engine
        .send_message(&SendMessageReq {
            queue_url: url.clone(),
            message_body: "after-delay".into(),
            delay_seconds: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();

    // Advance past DelaySeconds and fail the catalog lookup once.
    fx.clock.advance_ms(11_000);
    fx.table.fail_next_get_for("delayed-recover", 1);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.table.injected_count(), 1);

    // Before backoff elapses, the delayed message is not ready yet.
    assert!(fx.receive_now(&url, 1, 30).await.is_empty());

    // Advance by backoff and drive the wheel: delayed promotion recovers and delivers the message.
    fx.clock.advance_ms(50);
    fx.engine.drive_wheel_once();

    let attrs = fx
        .engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.clone(),
            attribute_names: vec![
                "ApproximateNumberOfMessages".into(),
                "ApproximateNumberOfMessagesDelayed".into(),
            ],
        })
        .await
        .unwrap();
    assert_eq!(attrs.attributes["ApproximateNumberOfMessages"], "1");
    assert_eq!(attrs.attributes["ApproximateNumberOfMessagesDelayed"], "0");

    let got = fx.receive_now(&url, 1, 30).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, "after-delay");
}

#[tokio::test]
async fn failing_queue_does_not_delay_unrelated_queue_due_timers() {
    let fx = TestFixture::new(Limits::default()).await;
    let mut attrs = BTreeMap::new();
    attrs.insert("FifoQueue".into(), "true".into());
    let (bad_url, _) = fx.create_queue("bad-q.fifo", attrs.clone()).await;
    let (good_url, _) = fx.create_queue("good-q.fifo", attrs).await;

    fx.send_fifo(&bad_url, "g1", "b1", "bad-msg").await;
    fx.send_fifo(&good_url, "g1", "g1", "good-msg").await;

    assert_eq!(fx.receive_now(&bad_url, 1, 30).await.len(), 1);
    assert_eq!(fx.receive_now(&good_url, 1, 30).await.len(), 1);

    // Fail bad-q repeatedly while good-q stays healthy.
    fx.table.fail_next_get_for("bad-q.fifo", 10);
    fx.clock.advance_ms(31_000);
    fx.engine.drive_wheel_once();

    // good-q's timer must progress immediately on the same tick without waiting for bad-q.
    let good_recovered = fx.receive_now(&good_url, 1, 30).await;
    assert_eq!(good_recovered.len(), 1);
    assert_eq!(good_recovered[0].body, "good-msg");

    // Repeated failures on bad-q back off cleanly and recover once the failure clears.
    for step_ms in [50, 100, 200] {
        fx.clock.advance_ms(step_ms);
        fx.engine.drive_wheel_once();
    }
    fx.table.clear_failures();
    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();

    let bad_recovered = fx.receive_now(&bad_url, 1, 30).await;
    assert_eq!(bad_recovered.len(), 1);
    assert_eq!(bad_recovered[0].body, "bad-msg");
}

#[tokio::test]
async fn deleting_message_while_dlq_retry_is_pending_prevents_obsolete_redrive() {
    let fx = TestFixture::new(Limits::default()).await;
    let (dlq_url, dlq_arn) = fx.create_queue("cancel-dlq", BTreeMap::new()).await;
    let src_attrs = BTreeMap::from([(
        "RedrivePolicy".into(),
        serde_json::json!({
            "deadLetterTargetArn": dlq_arn,
            "maxReceiveCount": 1
        })
        .to_string(),
    )]);
    let (src_url, _) = fx.create_queue("cancel-dlq-src", src_attrs).await;
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: src_url.clone(),
            message_body: "delete-before-redrive".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let msg = fx.receive_now(&src_url, 1, 30).await.remove(0);

    // Fail the VisibilityExpire tick once so redrive is queued for retry.
    fx.clock.advance_ms(31_000);
    fx.table.fail_next_get_for("cancel-dlq-src", 1);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.engine.timer_metrics().pending_retries, 1);

    // Delete the message before the retry fires: retry cancels and DLQ stays empty.
    fx.engine
        .delete_message(&DeleteMessageReq {
            queue_url: src_url.clone(),
            receipt_handle: msg.receipt_handle,
        })
        .await
        .unwrap();
    assert_eq!(fx.engine.timer_metrics().pending_retries, 0);
    assert_eq!(fx.engine.timer_metrics().retries_cancelled_total, 1);

    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();
    assert!(fx.receive_now(&dlq_url, 10, 30).await.is_empty());
    assert!(fx.receive_now(&src_url, 10, 30).await.is_empty());
}
