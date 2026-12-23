use crate::support::{create_store, open_store};
use std::time::Duration;
use volume::{
    Error, Limits, PAGE_BYTES,
    device::{FaultAction, FaultInjection},
    telemetry::TimingCounters,
};

fn observed_once(timing: &TimingCounters) {
    assert_eq!(
        (
            timing.count,
            timing.histogram.iter().sum::<u64>(),
            timing.max_ns
        ),
        (1, 1, timing.total_ns)
    );
}

#[test]
fn commit_metrics_record_barriers_noop_admission_errors_and_faulted_stages() {
    let directory = tempfile::tempdir().unwrap();
    let store = create_store(
        &directory.path().join("metrics"),
        32 << 20,
        Limits::default(),
    );
    assert_eq!(store.telemetry().commit, Default::default());
    store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
    let first = store.telemetry().commit;
    for timing in [
        &first.writer_admission,
        &first.group_mutex_wait,
        &first.overlay_apply,
        &first.pending_write,
        &first.payload_flush,
        &first.root_publish,
        &first.witness_b,
        &first.device_commit,
        &first.transaction_commit,
    ] {
        observed_once(timing);
        assert_eq!(timing.errors, 0);
    }
    assert!(
        (
            first.io.flush_errors,
            first.witness_a.count,
            first.io.flush_calls
        ) == (0, 0, 2)
    );
    assert_eq!(
        (first.io.data_flush_calls, first.io.all_flush_calls),
        if cfg!(target_os = "linux") {
            (2, 0)
        } else {
            (0, 2)
        }
    );
    assert!(
        first.io.write_calls >= 3
            && first.io.write_requested_bytes == first.io.write_completed_bytes
            && first
                .io
                .write_completed_bytes
                .is_multiple_of(PAGE_BYTES as u64)
    );
    let detailed = [
        &first.pending_write,
        &first.payload_flush,
        &first.root_publish,
        &first.witness_a,
        &first.witness_b,
    ];
    assert!(
        detailed.iter().map(|t| t.total_ns).sum::<u64>() <= first.device_commit.total_ns
            && first.device_commit.total_ns <= first.transaction_commit.total_ns
    );
    store.transaction(|_| Ok(())).unwrap();
    let noop = store.telemetry().commit;
    assert!(
        (noop.transaction_commit.count, noop.overlay_apply.count) == (2, 2)
            && noop.device_commit == first.device_commit
            && noop.io == first.io
    );
    assert_eq!(store.get(b"key").unwrap().unwrap().as_slice(), b"value");

    let active = store.begin_write().unwrap();
    assert!(
        matches!(store.begin_write(), Err(Error::ResourceExhausted(_)))
            && matches!(
                store.begin_write_wait(Duration::ZERO),
                Err(Error::ResourceExhausted(_))
            )
    );
    drop(active);
    let counters = store.telemetry().commit;
    assert!(
        (
            counters.writer_admission.count,
            counters.writer_admission.errors,
            counters.group_mutex_wait.count,
            counters.transaction_commit.count,
            store.activity().write_waiters
        ) == (5, 2, 3, 2, 0)
    );

    // The tree page, then root, payload flush and both witness pages.
    for event in 1..=6 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fault");
        let store = create_store(&path, 32 << 20, Limits::default());
        // Open the tree's extent first, so the faulted commit writes one buffered page.
        store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
        let mut tx = store.begin_write().unwrap();
        tx.put(b"key", b"new").unwrap();
        tx.inject_fault(Some(FaultInjection {
            event,
            action: FaultAction::FailBefore,
        }))
        .unwrap();
        assert!(tx.commit().is_err() && store.is_fenced());
        let c = store.telemetry().commit;
        let reached = |stage: usize| u64::from(event >= stage);
        assert_eq!(
            (
                c.device_commit.errors,
                c.transaction_commit.errors,
                c.root_publish.count,
                c.root_publish.errors
            ),
            (reached(2), 1, 1 + reached(2), u64::from(event == 2))
        );
        assert_eq!(
            (
                c.payload_flush.count,
                c.payload_flush.errors,
                c.witness_a.count,
                c.witness_a.errors
            ),
            (
                1 + reached(3),
                u64::from(event == 3),
                reached(4),
                u64::from(event == 4)
            )
        );
        assert_eq!(
            (
                c.witness_b.count,
                c.witness_b.errors,
                c.io.flush_calls,
                c.io.flush_errors
            ),
            (1 + reached(5), reached(5), 2 + reached(4), 0)
        );
        drop(store);
        assert!(!open_store(&path, Limits::default()).is_fenced());
    }
}
