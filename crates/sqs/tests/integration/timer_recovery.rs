//! Controlled-clock regression tests for #2683: recovering due SQS timers
//! after transient catalog, runtime-open, and storage failures.

use crate::support::{
    ClockEngineHarness, create_q, del_msg, q_attrs, recv_msgs, redrive_attrs, send_msg,
};
use contracts::sqs::{SendMessageReq, SqsPort};
use std::{collections::BTreeMap, sync::Arc};
use volume::Limits;

#[tokio::test]
async fn fifo_visibility_timeout_recovers_after_storage_access_failure_without_double_redrive() {
    let fx = ClockEngineHarness::new(10_000_000).await;
    let restricted = fx.extra_store(
        "restricted-dlq-src.img",
        Limits {
            max_read_views: 1,
            ..Limits::default()
        },
    );
    fx.router
        .route_queue_prefix("fifo-dlq-src.fifo", Arc::clone(&restricted));

    let dlq = create_q(
        &fx.engine,
        "fifo-dlq.fifo",
        BTreeMap::from([("FifoQueue".into(), "true".into())]),
    )
    .await;
    let src = create_q(
        &fx.engine,
        "fifo-dlq-src.fifo",
        redrive_attrs(&dlq.queue_arn, 2, true),
    )
    .await;

    fx.send_fifo(&src.queue_url, "g1", "d1", "poison-head")
        .await;
    fx.send_fifo(&src.queue_url, "g1", "d2", "healthy-tail")
        .await;

    let r1 = recv_msgs(&fx.engine, &src.queue_url, 1, Some(30), None).await;
    assert_eq!(r1[0].body, "poison-head");
    fx.tick(31_000);

    let r2 = recv_msgs(&fx.engine, &src.queue_url, 1, Some(30), None).await;
    assert_eq!(
        (
            r2[0].body.as_str(),
            r2[0].attributes["ApproximateReceiveCount"].as_str()
        ),
        ("poison-head", "2")
    );

    // Exhaust read-view limit on expiry tick, then recover without double-redrive.
    fx.clock.advance_ms(31_000);
    let pin = restricted.snapshot().unwrap();
    fx.engine.drive_wheel_once();
    drop(pin);

    fx.tick(50);
    fx.tick(5_000);

    let dlq_msgs = recv_msgs(&fx.engine, &dlq.queue_url, 10, Some(30), None).await;
    assert_eq!(
        (dlq_msgs.len(), dlq_msgs[0].body.as_str()),
        (1, "poison-head")
    );
    let next_src = recv_msgs(&fx.engine, &src.queue_url, 10, Some(30), None).await;
    assert_eq!(
        (next_src.len(), next_src[0].body.as_str()),
        (1, "healthy-tail")
    );
}

#[tokio::test]
async fn delay_promote_recovers_after_catalog_failure_and_wakes_receiver() {
    let fx = ClockEngineHarness::new(10_000_000).await;
    let url = create_q(&fx.engine, "delayed-recover", BTreeMap::new())
        .await
        .queue_url;

    fx.engine
        .send_message(&SendMessageReq {
            queue_url: url.clone(),
            message_body: "after-delay".into(),
            delay_seconds: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();

    fx.table.fail_next_get_for("delayed-recover", 1);
    fx.tick(11_000);
    assert_eq!(fx.table.injected_count(), 1);
    assert!(
        recv_msgs(&fx.engine, &url, 1, Some(30), None)
            .await
            .is_empty()
    );

    fx.tick(50);
    let attrs = q_attrs(&fx.engine, &url).await;
    assert_eq!(
        (
            attrs["ApproximateNumberOfMessages"].as_str(),
            attrs["ApproximateNumberOfMessagesDelayed"].as_str()
        ),
        ("1", "0")
    );
    let got = recv_msgs(&fx.engine, &url, 1, Some(30), None).await;
    assert_eq!((got.len(), got[0].body.as_str()), (1, "after-delay"));
}

#[tokio::test]
async fn failing_queue_does_not_delay_unrelated_queue_due_timers() {
    let fx = ClockEngineHarness::new(10_000_000).await;
    let bad_url = fx.create_fifo("bad-q.fifo").await;
    let good_url = fx.create_fifo("good-q.fifo").await;

    fx.send_fifo(&bad_url, "g1", "b1", "bad-msg").await;
    fx.send_fifo(&good_url, "g1", "g1", "good-msg").await;
    assert_eq!(
        recv_msgs(&fx.engine, &bad_url, 1, Some(30), None)
            .await
            .len(),
        1
    );
    assert_eq!(
        recv_msgs(&fx.engine, &good_url, 1, Some(30), None)
            .await
            .len(),
        1
    );

    fx.table.fail_next_get_for("bad-q.fifo", 10);
    fx.tick(31_000);
    let good = recv_msgs(&fx.engine, &good_url, 1, Some(30), None).await;
    assert_eq!((good.len(), good[0].body.as_str()), (1, "good-msg"));

    for step_ms in [50, 100, 200] {
        fx.tick(step_ms);
    }
    fx.table.clear_failures();
    fx.tick(5_000);
    let bad = recv_msgs(&fx.engine, &bad_url, 1, Some(30), None).await;
    assert_eq!((bad.len(), bad[0].body.as_str()), (1, "bad-msg"));
}

#[tokio::test]
async fn deleting_message_while_dlq_retry_is_pending_prevents_obsolete_redrive() {
    let fx = ClockEngineHarness::new(10_000_000).await;
    let dlq = create_q(&fx.engine, "cancel-dlq", BTreeMap::new()).await;
    let src = create_q(
        &fx.engine,
        "cancel-dlq-src",
        redrive_attrs(&dlq.queue_arn, 1, false),
    )
    .await;
    send_msg(&fx.engine, &src.queue_url, "delete-before-redrive").await;
    let msg = recv_msgs(&fx.engine, &src.queue_url, 1, Some(30), None)
        .await
        .remove(0);

    fx.table.fail_next_get_for("cancel-dlq-src", 1);
    fx.tick(31_000);
    assert_eq!(fx.engine.timer_metrics().pending_retries, 1);

    del_msg(&fx.engine, &src.queue_url, &msg.receipt_handle).await;
    assert_eq!(fx.engine.timer_metrics().pending_retries, 0);
    assert_eq!(fx.engine.timer_metrics().retries_cancelled_total, 1);

    fx.tick(5_000);
    assert!(
        recv_msgs(&fx.engine, &dlq.queue_url, 10, Some(30), None)
            .await
            .is_empty()
    );
    assert!(
        recv_msgs(&fx.engine, &src.queue_url, 10, Some(30), None)
            .await
            .is_empty()
    );
}
