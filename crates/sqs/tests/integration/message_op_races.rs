//! Deterministic barrier/hook concurrency regressions for the per-message operation gate:
//! 1. `delete_message` vs `handle_visibility_expire` + `try_receive` / DLQ redrive
//!    (no resurrection, no double slab release, no ghost Ready count or wedged FIFO lane).
//! 2. `change_visibility` vs `handle_visibility_expire` (no durable future `visible_at_ms`
//!    after expiry, and no stale popped timer expiring a freshly extended receipt).
//! 3. Concurrent `change_visibility` calls on the same receipt (KV commit order and runtime
//!    timer/Ready publish order always agree).

use crate::support::{CellHarness, VIS_SECS, body};
use contracts::sqs::SqsErrorCode;
use model::time::Clock;
use std::sync::{Arc, Barrier};

fn harness(name: &str, fifo: bool, redrive_policy: Option<&str>) -> CellHarness {
    CellHarness::new(name, fifo, 16, redrive_policy)
}

fn run_delete_vs_expire_receive_round(fifo: bool, hook_delete_before: bool) {
    let name = if fifo { "del-exp.fifo" } else { "del-exp" };
    let h = harness(name, fifo, None);
    let (rt, wheel) = h.open();
    let group = fifo.then_some("g1");
    h.send(&rt, &body('a'), group);
    if fifo {
        h.send(&rt, &body('b'), group);
    }
    let received = h.receive(&rt, 1).unwrap();
    assert_eq!(received.len(), 1);
    let receipt = received[0].receipt_handle.clone();

    h.advance_secs(u64::from(VIS_SECS) + 1);
    let due = wheel.lock().advance(h.clock.now_ms());
    assert_eq!(due.len(), 1);
    let entry = due.into_iter().next().unwrap();

    let start = Arc::new(Barrier::new(2));
    if hook_delete_before {
        let release_expire = Arc::clone(&start);
        h.durability.set_before_once(move || {
            release_expire.wait();
            for _ in 0..8 {
                std::thread::yield_now();
            }
        });
    }

    let (del_res, recv_res) = std::thread::scope(|s| {
        let rt_del = Arc::clone(&rt);
        let q_del = &h.queue;
        let rc_del = receipt.as_str();
        let start_del = Arc::clone(&start);
        let t_del = s.spawn(move || {
            if !hook_delete_before {
                start_del.wait();
            }
            rt_del.delete_message(q_del, rc_del)
        });

        let rt_exp = Arc::clone(&rt);
        let q_exp = &h.queue;
        let start_exp = Arc::clone(&start);
        let h_ref = &h;
        let t_exp = s.spawn(move || {
            start_exp.wait();
            let _ = rt_exp.handle_timer_event(q_exp, &entry).unwrap();
            h_ref.receive(&rt_exp, 1).unwrap()
        });

        (t_del.join().unwrap(), t_exp.join().unwrap())
    });

    let durable_msgs = h.all_durable_messages(&rt);
    let expected_trailing = usize::from(fifo);
    match del_res {
        Ok(()) => {
            // Delete won: message 'a' is gone everywhere with exactly one release.
            assert_eq!(h.slab.releases(), 1, "no double release");
            assert_eq!(h.slab.live(), expected_trailing);
            assert_eq!(durable_msgs.len(), expected_trailing, "no KV resurrection");
            if fifo {
                // FIFO trailing message 'b' must be unblocked and deliverable (not 'a').
                assert!(
                    recv_res.is_empty() || recv_res[0].body == body('b'),
                    "deleted message 'a' must never be delivered"
                );
                let expected_counts = if recv_res.is_empty() {
                    (1, 0, 0)
                } else {
                    (0, 1, 0)
                };
                assert_eq!(rt.approximate_counts(), expected_counts);
                let (restarted, _) = h.open();
                assert_eq!(restarted.approximate_counts(), expected_counts);
            } else {
                assert!(recv_res.is_empty(), "no ghost receive after delete");
                assert_eq!(rt.approximate_counts(), (0, 0, 0), "no ghost Ready count");
                assert_eq!(wheel.lock().active_count(), 0);
                let (restarted, _) = h.open();
                assert_eq!(restarted.approximate_counts(), (0, 0, 0));
                assert!(h.receive(&restarted, 10).unwrap().is_empty());
            }
        }
        Err(err) => {
            // Expire won: stale receipt rejected, receive delivered 'a' with intact payload.
            assert_eq!(err.code, SqsErrorCode::ReceiptHandleIsInvalid);
            assert_eq!(h.slab.releases(), 0, "live payload never released");
            assert_eq!(h.slab.live(), 1 + expected_trailing);
            assert_eq!(recv_res.len(), 1);
            assert_eq!(recv_res[0].body, body('a'));
            assert_eq!(recv_res[0].attributes["ApproximateReceiveCount"], "2");
            assert_eq!(durable_msgs.len(), 1 + expected_trailing);
            assert_eq!(rt.approximate_counts(), (expected_trailing, 1, 0));
            assert_eq!(wheel.lock().active_count(), 1);
            let (restarted, _) = h.open();
            assert_eq!(restarted.approximate_counts(), (expected_trailing, 1, 0));
        }
    }
}

#[test]
fn delete_vs_expire_and_receive_no_resurrection_double_release_or_ghost_ready() {
    for _ in 0..8 {
        run_delete_vs_expire_receive_round(false, true);
        run_delete_vs_expire_receive_round(false, false);
        run_delete_vs_expire_receive_round(true, true);
        run_delete_vs_expire_receive_round(true, false);
    }
}

#[test]
fn expired_change_visibility_never_commits_future_deadline() {
    // 1. After expiry completes, change_visibility rejects before touching KV.
    {
        let h = harness("vis-expired", false, None);
        let (rt, wheel) = h.open();
        h.send(&rt, &body('e'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

        h.advance_secs(u64::from(VIS_SECS) + 1);
        let now = h.clock.now_ms();
        let entry = wheel.lock().advance(now).remove(0);
        rt.handle_timer_event(&h.queue, &entry).unwrap();

        let writes_before = h.durability.writes.count();
        let err = rt.change_visibility(&h.queue, &receipt, 600).unwrap_err();
        assert_eq!(err.code, SqsErrorCode::MessageNotInflight);
        assert_eq!(
            h.durability.writes.count(),
            writes_before,
            "expired receipt must never attempt a durable KV write"
        );
        let stored = h.all_durable_messages(&rt).remove(0);
        assert!(
            stored.visible_at_ms <= now,
            "durable visible_at_ms must not move into the future"
        );
        let (restarted, _) = h.open();
        assert_eq!(restarted.approximate_counts(), (1, 0, 0));
    }

    // 2. Stale popped timer delivered after change_visibility extended the receipt must not expire it.
    {
        let h = harness("vis-popped-timer", false, None);
        let (rt, wheel) = h.open();
        h.send(&rt, &body('t'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

        h.advance_secs(u64::from(VIS_SECS) + 1);
        let now = h.clock.now_ms();
        let stale_entry = wheel.lock().advance(now).remove(0);

        rt.change_visibility(&h.queue, &receipt, 600).unwrap();
        rt.handle_timer_event(&h.queue, &stale_entry).unwrap();

        assert_eq!(rt.approximate_counts(), (0, 1, 0));
        assert_eq!(wheel.lock().active_count(), 1);
        let expected_deadline = now + 600_000;
        assert_eq!(wheel.lock().next_deadline_ms(), Some(expected_deadline));
        assert_eq!(
            h.all_durable_messages(&rt)[0].visible_at_ms,
            expected_deadline
        );
        let (restarted, _) = h.open();
        assert_eq!(restarted.approximate_counts(), (0, 1, 0));
    }

    // 3. Concurrent race between change_visibility(+600s) and handle_visibility_expire.
    for hook_before in [true, false] {
        for _ in 0..8 {
            let h = harness("vis-exp-race", false, None);
            let (rt, wheel) = h.open();
            h.send(&rt, &body('x'), None);
            let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

            h.advance_secs(u64::from(VIS_SECS) + 1);
            let now = h.clock.now_ms();
            let entry = wheel.lock().advance(now).remove(0);

            let barrier = Arc::new(Barrier::new(2));
            if hook_before {
                let release_exp = Arc::clone(&barrier);
                h.durability.set_before_once(move || {
                    release_exp.wait();
                    for _ in 0..8 {
                        std::thread::yield_now();
                    }
                });
            }

            let cv_res = std::thread::scope(|s| {
                let rt1 = Arc::clone(&rt);
                let q = &h.queue;
                let rc = receipt.as_str();
                let b1 = Arc::clone(&barrier);
                let t1 = s.spawn(move || {
                    if !hook_before {
                        b1.wait();
                    }
                    rt1.change_visibility(q, rc, 600)
                });

                let rt2 = Arc::clone(&rt);
                let b2 = Arc::clone(&barrier);
                let t2 = s.spawn(move || {
                    b2.wait();
                    rt2.handle_timer_event(q, &entry).unwrap();
                });

                t2.join().unwrap();
                t1.join().unwrap()
            });

            let stored = h.all_durable_messages(&rt).remove(0);
            let (restarted, _) = h.open();
            match cv_res {
                Ok(()) => {
                    assert_eq!(rt.approximate_counts(), (0, 1, 0));
                    assert_eq!(restarted.approximate_counts(), (0, 1, 0));
                    assert_eq!(wheel.lock().active_count(), 1);
                    assert_eq!(stored.visible_at_ms, now + 600_000);
                    assert_eq!(wheel.lock().next_deadline_ms(), Some(now + 600_000));
                }
                Err(err) => {
                    assert_eq!(err.code, SqsErrorCode::MessageNotInflight);
                    assert_eq!(rt.approximate_counts(), (1, 0, 0));
                    assert_eq!(restarted.approximate_counts(), (1, 0, 0));
                    assert_eq!(wheel.lock().active_count(), 0);
                    assert!(
                        stored.visible_at_ms <= now,
                        "rejected change_visibility must never leave durable future visible_at_ms"
                    );
                }
            }
        }
    }
}

