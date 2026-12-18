//! Controlled-clock regression tests for #2684: FIFO `ReceiveRequestAttemptId`
//! replay, visibility reset, invalidation, five-minute window, and restart behavior.

use crate::support::{ClockEngineHarness, del_msg, q_attrs, recv_msgs, set_vis};

#[tokio::test]
async fn fifo_immediate_retry_replays_identical_message_receipt_count_and_resets_visibility() {
    let h = ClockEngineHarness::new(100_000_000).await;
    let url = h.create_fifo("attempt-basic.fifo").await;
    let sent_id = h.send_fifo(&url, "g1", "d1", "only-once-payload").await;

    let first = recv_msgs(&h.engine, &url, 1, Some(30), Some("att-1")).await;
    assert_eq!(
        (
            first.len(),
            first[0].message_id.as_str(),
            first[0].body.as_str(),
            first[0].attributes["ApproximateReceiveCount"].as_str(),
        ),
        (1, sent_id.as_str(), "only-once-payload", "1")
    );

    // Immediate retry and mid-visibility retry replay identically and reset visibility deadline.
    for delta in [0, 15_000] {
        h.clock.advance_ms(delta);
        let r = recv_msgs(&h.engine, &url, 1, Some(30), Some("att-1")).await;
        assert_eq!(r.len(), 1);
        assert_eq!(
            (&r[0].message_id, &r[0].receipt_handle),
            (&first[0].message_id, &first[0].receipt_handle)
        );
        assert_eq!(r[0].attributes["ApproximateReceiveCount"], "1");
    }

    // Past original 30s deadline (t=+35s), still invisible due to reset to t=+45s.
    h.tick(20_000);
    assert!(
        recv_msgs(&h.engine, &url, 1, Some(30), None)
            .await
            .is_empty()
    );
    assert_eq!(
        q_attrs(&h.engine, &url).await["ApproximateNumberOfMessagesNotVisible"],
        "1"
    );

    // Past reset 45s deadline (t=+46s): redelivers with fresh handle and count=2.
    h.tick(11_000);
    let redelivered = recv_msgs(&h.engine, &url, 1, Some(30), Some("att-1")).await;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].message_id, first[0].message_id);
    assert_ne!(redelivered[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}

#[tokio::test]
async fn multi_message_batch_preserves_order_and_invalidates_on_delete_or_visibility_change() {
    let h = ClockEngineHarness::new(100_000_000).await;
    let url = h.create_fifo("attempt-batch.fifo").await;
    for (g, d, b) in [
        ("g1", "d1", "g1-1"),
        ("g2", "d2", "g2-1"),
        ("g1", "d3", "g1-2"),
        ("g2", "d4", "g2-2"),
    ] {
        h.send_fifo(&url, g, d, b).await;
    }

    let batch = recv_msgs(&h.engine, &url, 2, Some(30), Some("batch-att")).await;
    assert_eq!(batch.len(), 2);
    h.clock.advance_ms(10_000);
    let replay = recv_msgs(&h.engine, &url, 2, Some(30), Some("batch-att")).await;
    assert_eq!(replay.len(), 2);
    for i in 0..2 {
        assert_eq!(
            (
                &replay[i].message_id,
                &replay[i].receipt_handle,
                &replay[i].body
            ),
            (
                &batch[i].message_id,
                &batch[i].receipt_handle,
                &batch[i].body
            )
        );
        assert_eq!(replay[i].attributes["ApproximateReceiveCount"], "1");
    }

    // Delete one message -> attempt invalidated.
    del_msg(&h.engine, &url, &batch[0].receipt_handle).await;
    let after_del = recv_msgs(&h.engine, &url, 2, Some(30), Some("batch-att")).await;
    assert!(
        after_del
            .iter()
            .all(|m| m.message_id != batch[0].message_id && m.message_id != batch[1].message_id)
    );
    del_msg(&h.engine, &url, &batch[1].receipt_handle).await;
    for m in &after_del {
        del_msg(&h.engine, &url, &m.receipt_handle).await;
    }

    // Explicit ChangeMessageVisibility(>0) invalidates attempt.
    h.send_fifo(&url, "gv1", "dv1", "v1").await;
    h.send_fifo(&url, "gv2", "dv2", "v2").await;
    let vis_batch = recv_msgs(&h.engine, &url, 2, Some(30), Some("vis-att")).await;
    set_vis(&h.engine, &url, &vis_batch[1].receipt_handle, 60).await;
    assert!(
        recv_msgs(&h.engine, &url, 2, Some(30), Some("vis-att"))
            .await
            .is_empty()
    );

    // Explicit ChangeMessageVisibility(0) invalidates attempt and redelivers fresh handle.
    h.send_fifo(&url, "gz1", "dz1", "z1").await;
    let zero_batch = recv_msgs(&h.engine, &url, 1, Some(30), Some("zero-att")).await;
    set_vis(&h.engine, &url, &zero_batch[0].receipt_handle, 0).await;
    let after_zero = recv_msgs(&h.engine, &url, 1, Some(30), Some("zero-att")).await;
    assert_eq!(
        (after_zero.len(), after_zero[0].message_id.as_str()),
        (1, zero_batch[0].message_id.as_str())
    );
    assert_ne!(after_zero[0].receipt_handle, zero_batch[0].receipt_handle);
    assert_eq!(after_zero[0].attributes["ApproximateReceiveCount"], "2");

    // Same-group multi-message batch preserves exact sequence order on replay.
    let sg_url = h.create_fifo("attempt-same-group.fifo").await;
    let ids = [
        h.send_fifo(&sg_url, "sg", "s1", "first").await,
        h.send_fifo(&sg_url, "sg", "s2", "second").await,
        h.send_fifo(&sg_url, "sg", "s3", "third").await,
    ];
    let sg_batch = recv_msgs(&h.engine, &sg_url, 3, Some(30), Some("sg-att")).await;
    assert_eq!(
        sg_batch
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        ids.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let sg_replay = recv_msgs(&h.engine, &sg_url, 3, Some(30), Some("sg-att")).await;
    for i in 0..3 {
        assert_eq!(
            (&sg_replay[i].message_id, &sg_replay[i].receipt_handle),
            (&sg_batch[i].message_id, &sg_batch[i].receipt_handle)
        );
        assert_eq!(sg_replay[i].attributes["ApproximateReceiveCount"], "1");
    }
}

#[tokio::test]
async fn five_minute_window_expiry_stops_replay_even_while_still_invisible() {
    let h = ClockEngineHarness::new(100_000_000).await;
    let url = h.create_fifo("attempt-window.fifo").await;
    h.send_fifo(&url, "g1", "d1", "long-vis-msg").await;

    let first = recv_msgs(&h.engine, &url, 1, Some(600), Some("win-att")).await;
    h.clock.advance_ms(299_999);
    let before = recv_msgs(&h.engine, &url, 1, Some(600), Some("win-att")).await;
    assert_eq!(
        (before.len(), &before[0].receipt_handle),
        (1, &first[0].receipt_handle)
    );

    h.clock.advance_ms(1);
    assert!(
        recv_msgs(&h.engine, &url, 1, Some(600), Some("win-att"))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn restart_or_ownership_move_returns_normal_receive_never_stale_handle() {
    let h = ClockEngineHarness::new(100_000_000).await;
    let url = h.create_fifo("attempt-restart.fifo").await;
    let m1 = h.send_fifo(&url, "g1", "d1", "before-restart").await;
    let m2 = h.send_fifo(&url, "g2", "d2", "other-group").await;

    let first = recv_msgs(&h.engine, &url, 1, Some(30), Some("restart-att")).await;
    let first_id = first[0].message_id.clone();
    let other_id = if first_id == m1 { m2 } else { m1 };

    let engine2 = h.reopen_engine().await;
    h.clock.advance_ms(10_000);
    let after_restart = recv_msgs(&engine2, &url, 1, Some(30), Some("restart-att")).await;
    assert_eq!(
        (after_restart.len(), after_restart[0].message_id.as_str()),
        (1, other_id.as_str())
    );
    assert_ne!(after_restart[0].receipt_handle, first[0].receipt_handle);

    h.clock.advance_ms(21_000);
    engine2.drive_wheel_once();
    let redelivered = recv_msgs(&engine2, &url, 1, Some(30), Some("restart-att-2")).await;
    assert_eq!(
        (redelivered.len(), redelivered[0].message_id.as_str()),
        (1, first_id.as_str())
    );
    assert_ne!(redelivered[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}
