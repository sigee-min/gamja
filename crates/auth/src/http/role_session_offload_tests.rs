use super::{
    tests::{basic_role_headers, setup_resolver_fixture_with_tables},
    *,
};
use contracts::{table::PlatformTableClient, test_support::MemTable};
use parking_lot::{Condvar, Mutex};
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Instant,
};
use tokio::sync::mpsc;

// Longer than the async assertions' timeout so ordinary async failures unwind
// first, but independent of Tokio in case a table read blocks its only worker.
const READ_GATE_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Default)]
enum GateState {
    #[default]
    Open,
    Armed {
        deadline: Instant,
        entered_tx: mpsc::UnboundedSender<()>,
    },
    Expired,
}

struct ReadGate {
    state: Mutex<GateState>,
    release_cv: Condvar,
    fail_reads: AtomicBool,
    get_calls: AtomicUsize,
}

struct ArmedReadGate<'a> {
    gate: &'a ReadGate,
}

impl ArmedReadGate<'_> {
    fn release(self) {
        let mut st = self.gate.state.lock();
        self.gate.release_locked(&mut st);
        assert!(
            matches!(*st, GateState::Open),
            "read gate deadline elapsed before explicit release"
        );
    }
}

impl Drop for ArmedReadGate<'_> {
    fn drop(&mut self) {
        // Release parked blocking workers even if an async assertion panics.
        self.gate.release_locked(&mut self.gate.state.lock());
    }
}

impl ReadGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState::default()),
            release_cv: Condvar::new(),
            fail_reads: AtomicBool::new(false),
            get_calls: AtomicUsize::new(0),
        })
    }

    fn arm(&self, timeout: Duration) -> (ArmedReadGate<'_>, mpsc::UnboundedReceiver<()>) {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.state.lock() = GateState::Armed {
            deadline: Instant::now() + timeout,
            entered_tx: tx,
        };
        (ArmedReadGate { gate: self }, rx)
    }

    fn release_locked(&self, st: &mut GateState) {
        if let GateState::Armed { deadline, .. } = st {
            *st = if Instant::now() >= *deadline {
                GateState::Expired
            } else {
                GateState::Open
            };
            self.release_cv.notify_all();
        }
    }

    fn enter_and_block(&self) {
        let mut st = self.state.lock();
        if let GateState::Armed { entered_tx, .. } = &*st {
            let _ = entered_tx.send(());
        }
        while let GateState::Armed { deadline, .. } = *st {
            // A monotonic deadline also covers synchronous reads that prevent
            // Tokio from polling its own timeout. Spurious wakes cannot extend it.
            if Instant::now() >= deadline {
                self.release_locked(&mut st);
                break;
            }
            self.release_cv.wait_until(&mut st, deadline);
        }
    }
}

#[test]
#[should_panic(expected = "read gate deadline elapsed before explicit release")]
fn read_gate_deadline_unblocks_sync_read_and_fails_release() {
    let gate = ReadGate::new();
    let (armed, _) = gate.arm(Duration::from_millis(10));
    let reader_gate = Arc::clone(&gate);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        reader_gate.enter_and_block();
        let _ = done_tx.send(());
    });
    // The test itself has a bounded wait, even if the gate deadline regresses.
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("deadline must unblock a synchronous read");
    reader.join().unwrap();
    assert!(matches!(*gate.state.lock(), GateState::Expired));
    armed.release();
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_armed_read_gate_unblocks_waiter() {
    let gate = ReadGate::new();
    let (armed, mut entered_rx) = gate.arm(READ_GATE_DEADLINE);
    let reader_gate = Arc::clone(&gate);
    let reader = tokio::task::spawn_blocking(move || reader_gate.enter_and_block());
    tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
        .await
        .expect("timeout waiting for blocked reader")
        .expect("reader entered gate");
    drop(armed);
    tokio::time::timeout(Duration::from_secs(5), reader)
        .await
        .expect("dropping the guard must promptly release the reader")
        .unwrap();
    assert!(matches!(*gate.state.lock(), GateState::Open));
}

fn gated_table_client(gate: Arc<ReadGate>) -> PlatformTableClient {
    let mem = Arc::new(MemTable::new());
    contracts::test_support::HookedTable::new(mem.clone())
        .on_get(move |port, req| {
            gate.get_calls.fetch_add(1, Ordering::AcqRel);
            if gate.fail_reads.load(Ordering::Acquire) {
                return Err(Error::backend_message("injected table get failure"));
            }
            gate.enter_and_block();
            port.get_item(req)
        })
        .platform_client(mem)
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_role_session_resolutions_do_not_block_async_worker_threads() {
    let gate = ReadGate::new();
    let (idp, resolver) =
        setup_resolver_fixture_with_tables(gated_table_client(Arc::clone(&gate))).await;
    let resolver = Arc::new(resolver);
    let role_arn = "arn:gamja:iam::tenant-a:role/reader";
    let jwt = idp.sign_jwt("alice", &["eng"]);
    let headers = basic_role_headers("tenant-a/reader", &jwt);

    // Warm the cache so both authenticate (resolve_role_by_arn + epoch) and resolve_role_session
    // (epoch) exercise the warm-hit blocking table read paths.
    let warm = resolver
        .authenticate(&headers, false)
        .await
        .unwrap()
        .expect("warm setup should succeed");

    let initial_slots = resolver.authority().state_slots.available_permits();
    let (armed, mut entered_rx) = gate.arm(READ_GATE_DEADLINE);

    let r1 = Arc::clone(&resolver);
    let h1 = headers.clone();
    let auth_task = tokio::spawn(async move { r1.authenticate(&h1, false).await });

    let r2 = Arc::clone(&resolver);
    let jwt2 = jwt.clone();
    let session_task = tokio::spawn(async move { r2.resolve_role_session(role_arn, &jwt2).await });

    // On a single-threaded Tokio runtime, receiving both notifications proves neither
    // resolve_role_by_arn nor authz_store().epoch() blocked the async worker thread.
    tokio::time::timeout(Duration::from_secs(5), async {
        entered_rx.recv().await.expect("first task entered gate");
        entered_rx.recv().await.expect("second task entered gate");

        // Unrelated async tasks must continue making progress while both table reads are blocked.
        let mut progress = 0usize;
        for _ in 0..8 {
            tokio::task::yield_now().await;
            progress += 1;
        }
        assert_eq!(progress, 8);
        assert_eq!(
            resolver.authority().state_slots.available_permits(),
            initial_slots - 2,
            "both in-flight blocking reads must hold state_slots permits"
        );
    })
    .await
    .expect("async worker must stay responsive while role-session table reads are blocked");

    armed.release();

    let auth_res = auth_task
        .await
        .unwrap()
        .unwrap()
        .expect("authenticate should succeed");
    let session_res = session_task
        .await
        .unwrap()
        .unwrap()
        .expect("resolve_role_session should succeed");
    assert!(Arc::ptr_eq(&warm, &auth_res));
    assert!(Arc::ptr_eq(&warm, &session_res));
    assert_eq!(
        resolver.authority().state_slots.available_permits(),
        initial_slots
    );
}

#[tokio::test(flavor = "current_thread")]
async fn blocking_permit_held_until_completion_on_cancel_and_exhaustion_fails_closed() {
    let gate = ReadGate::new();
    let (idp, resolver) =
        setup_resolver_fixture_with_tables(gated_table_client(Arc::clone(&gate))).await;
    let resolver = Arc::new(resolver);
    let role_arn = "arn:gamja:iam::tenant-a:role/reader";
    let jwt = idp.sign_jwt("alice", &["eng"]);
    let initial_slots = resolver.authority().state_slots.available_permits();

    // 1. Abort an in-flight resolve_role_session while its blocking table read is parked:
    //    the state_slots permit must stay owned by the blocking closure until actual completion.
    let (armed, mut entered_rx) = gate.arm(READ_GATE_DEADLINE);
    let r1 = Arc::clone(&resolver);
    let jwt1 = jwt.clone();
    let handle = tokio::spawn(async move { r1.resolve_role_session(role_arn, &jwt1).await });
    tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
        .await
        .expect("timeout waiting for blocking read")
        .expect("task entered gate");

    handle.abort();
    let _ = handle.await;
    assert_eq!(
        resolver.authority().state_slots.available_permits(),
        initial_slots - 1,
        "permit must remain held by blocking closure after caller cancellation"
    );

    armed.release();
    tokio::time::timeout(Duration::from_secs(5), async {
        while resolver.authority().state_slots.available_permits() != initial_slots {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("permit should be returned once blocking closure completes");

    // 2. Exhausting all state_slots fails closed with ResourceExhausted without calling TablePort.
    let _held = resolver
        .authority()
        .state_slots
        .clone()
        .acquire_many_owned(initial_slots as u32)
        .await
        .unwrap();
    let calls_before = gate.get_calls.load(Ordering::Acquire);

    let arn_err = resolver
        .resolve_authz_role_arn(Some("tenant-a/reader"), &jwt)
        .await
        .unwrap_err();
    assert!(
        matches!(arn_err, Error::ResourceExhausted(_)),
        "expected ResourceExhausted for resolve_authz_role_arn, got {arn_err:?}"
    );
    let sess_err = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .err()
        .expect("resolve_role_session should fail closed when state_slots are exhausted");
    assert!(
        matches!(sess_err, Error::ResourceExhausted(_)),
        "expected ResourceExhausted for resolve_role_session, got {sess_err:?}"
    );
    assert_eq!(
        gate.get_calls.load(Ordering::Acquire),
        calls_before,
        "exhausted state_slots must not invoke TablePort::get_item"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn table_read_errors_propagate_identically_across_offloaded_role_session_paths() {
    let gate = ReadGate::new();
    let (idp, resolver) =
        setup_resolver_fixture_with_tables(gated_table_client(Arc::clone(&gate))).await;
    let role_arn = "arn:gamja:iam::tenant-a:role/reader";
    let jwt = idp.sign_jwt("alice", &["eng"]);
    let headers = basic_role_headers("tenant-a/reader", &jwt);

    gate.fail_reads.store(true, Ordering::Release);

    let arn_err = resolver
        .resolve_authz_role_arn(Some("tenant-a/reader"), &jwt)
        .await
        .unwrap_err();
    assert!(
        matches!(arn_err, Error::Backend(_)),
        "expected Backend error from resolve_authz_role_arn, got {arn_err:?}"
    );

    let sess_err = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .err()
        .expect("resolve_role_session should propagate backend error");
    assert!(
        matches!(sess_err, Error::Backend(_)),
        "expected Backend error from resolve_role_session, got {sess_err:?}"
    );

    let auth_err = resolver
        .authenticate(&headers, false)
        .await
        .err()
        .expect("authenticate should propagate backend error");
    assert!(
        matches!(auth_err, Error::Backend(_)),
        "expected Backend error from authenticate, got {auth_err:?}"
    );
}
