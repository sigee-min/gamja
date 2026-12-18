//! Deterministic fault-injection regressions for #516: ReceiveMessage, DeleteMessage and
//! ChangeMessageVisibility publish runtime state (indexes, counters, visibility timers) only after
//! their durable write commits. A storage failure leaves the runtime exactly as before, a retry
//! re-attempts the durable operation, and a restarted runtime agrees with the persisted record.

use crate::support::{CellHarness, VIS_SECS, body};
use contracts::sqs::{SqsErrorCode, SqsMessage};

fn harness(name: &str, fifo: bool) -> CellHarness {
    CellHarness::new(name, fifo, 32, None)
}

fn receive_count(msg: &SqsMessage) -> &str {
    msg.attributes["ApproximateReceiveCount"].as_str()
}

#[test]
fn failed_receive_commit_leaves_fifo_messages_ready_in_order() {
    let h = harness("recv-commit.fifo", true);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('a'), Some("g"));
    h.send(&rt, &body('b'), Some("g"));

    h.durability
        .before
        .fail_io_after(0, "injected durable write failure");
    assert!(h.receive(&rt, 10).is_err());
    assert_eq!(
        rt.approximate_counts(),
        (2, 0, 0),
        "nothing published inflight"
    );
    assert_eq!(
        wheel.lock().active_count(),
        0,
        "no visibility timer without a commit"
    );

    h.durability.before.clear();
    let batch = h.receive(&rt, 10).unwrap();
    let bodies: Vec<char> = batch
        .iter()
        .map(|m| m.body.chars().next().unwrap())
        .collect();
    assert_eq!(
        bodies,
        ['a', 'b'],
        "group order survives the failed receive"
    );
    assert!(
        batch.iter().all(|m| receive_count(m) == "1"),
        "failed receive never counted"
    );
    assert_eq!(rt.approximate_counts(), (0, 2, 0));
    assert_eq!(wheel.lock().active_count(), 2);
}

#[test]
fn failed_delete_keeps_receipt_retryable_and_restart_agrees_with_store() {
    let h = harness("delete-fail", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('d'), None);
    let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

    h.durability
        .before
        .fail_io_after(0, "injected durable write failure");
    assert!(rt.delete_message(&h.queue, &receipt).is_err());
    assert!(
        rt.delete_message(&h.queue, &receipt).is_err(),
        "a retry must re-attempt the durable delete, never report success"
    );
    assert_eq!(rt.approximate_counts(), (0, 1, 0));
    assert_eq!(wheel.lock().active_count(), 1, "visibility timer kept");
    assert_eq!((h.slab.live(), h.slab.releases()), (1, 0));

    // A restart after the failed delete still owns the durable inflight message.
    let (restarted, _) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 1, 0));
    drop(restarted);

    h.durability.before.clear();
    rt.delete_message(&h.queue, &receipt).unwrap();
    rt.delete_message(&h.queue, &receipt).unwrap();
    assert_eq!(rt.approximate_counts(), (0, 0, 0));
    assert_eq!(
        wheel.lock().active_count(),
        0,
        "timer cancelled after the commit"
    );
    assert_eq!(
        (h.slab.live(), h.slab.releases()),
        (0, 1),
        "payload released exactly once"
    );

    h.advance_secs(u64::from(VIS_SECS) + 1);
    let (restarted, _) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 0, 0));
    assert!(
        h.receive(&restarted, 10).unwrap().is_empty(),
        "deleted message never reappears"
    );
}

#[test]
fn failed_change_visibility_preserves_prior_timer_and_durable_deadline() {
    let h = harness("visibility-fail", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('v'), None);
    let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

    h.durability
        .before
        .fail_io_after(0, "injected durable write failure");
    assert!(rt.change_visibility(&h.queue, &receipt, 600).is_err());
    assert!(rt.change_visibility(&h.queue, &receipt, 0).is_err());
    assert_eq!(rt.approximate_counts(), (0, 1, 0));
    assert_eq!(
        wheel.lock().active_count(),
        1,
        "prior visibility timer kept"
    );
    h.durability.before.clear();

    // A restart reloads the original durable deadline, not the failed extension.
    let (restarted, restarted_wheel) = h.open();
    h.advance_secs(u64::from(VIS_SECS) + 1);
    assert_eq!(h.fire_due(&restarted, &restarted_wheel), 1);
    assert_eq!(restarted.approximate_counts(), (1, 0, 0));
    drop(restarted);

    // The live runtime's original timer still makes the message visible again.
    assert_eq!(h.fire_due(&rt, &wheel), 1);
    assert_eq!(rt.approximate_counts(), (1, 0, 0));
    let again = h.receive(&rt, 1).unwrap();
    assert_eq!(receive_count(&again[0]), "2");
    let stale = rt.change_visibility(&h.queue, &receipt, 60).unwrap_err();
    assert_eq!(stale.code, SqsErrorCode::MessageNotInflight);
}

#[test]
fn persisted_receipt_gen_preserves_active_receipt_and_fences_prior_receipt_across_restart() {
    let h = harness("receipt-gen-restart", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('g'), None);

    let first_receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;
    h.advance_secs(u64::from(VIS_SECS) + 1);
    assert_eq!(h.fire_due(&rt, &wheel), 1);

    // Second delivery advances the durable receipt generation.
    let second_receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;
    assert_ne!(first_receipt, second_receipt);
    drop(rt);

    let (restarted, restarted_wheel) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 1, 0));
    assert_eq!(restarted_wheel.lock().active_count(), 1);

    // Prior receipt stays fenced across restart.
    assert_eq!(
        restarted
            .change_visibility(&h.queue, &first_receipt, 60)
            .unwrap_err()
            .code,
        SqsErrorCode::MessageNotInflight
    );
    assert_eq!(
        restarted
            .delete_message(&h.queue, &first_receipt)
            .unwrap_err()
            .code,
        SqsErrorCode::ReceiptHandleIsInvalid
    );

    // Current active receipt survives restart for renewal and deletion.
    restarted
        .change_visibility(&h.queue, &second_receipt, 120)
        .unwrap();
    restarted.delete_message(&h.queue, &second_receipt).unwrap();
    assert_eq!(restarted.approximate_counts(), (0, 0, 0));
    assert_eq!(h.slab.live(), 0);
}
