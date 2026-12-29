//! Upload lifetime and progress deadlines shared by async ingress and blocking storage readers.

use std::{cell::RefCell, future::Future, io, sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};

/// Direct synchronous callers have no protocol deadline, but must not wait indefinitely
/// for rate-budget progress.
const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
struct State {
    deadline: Instant,
    failure: Option<io::ErrorKind>,
}

struct Shared {
    state: watch::Sender<State>,
    timeout: Duration,
    hard_deadline: Option<Instant>,
}

/// The upload's cancellation signal and deadline. RPC streaming uses a progress
/// deadline: server backpressure may extend a progressing upload beyond the body-read
/// budget, but neither a stalled consumer nor an exhausted limiter can wait forever.
/// HTTP staging additionally carries its absolute request deadline.
#[derive(Clone)]
pub struct UploadControl(Arc<Shared>);

thread_local! {
    static CURRENT: RefCell<Option<UploadControl>> = const { RefCell::new(None) };
}

impl UploadControl {
    pub fn new(timeout: Duration, hard_deadline: Option<Instant>) -> Self {
        let deadline = cap_deadline(Instant::now() + timeout, hard_deadline);
        Self(Arc::new(Shared {
            state: watch::channel(State {
                deadline,
                failure: None,
            })
            .0,
            timeout,
            hard_deadline,
        }))
    }

    /// Scoped propagation through synchronous Read-based ports and their decorators.
    pub fn with_sync<T>(&self, work: impl FnOnce() -> T) -> T {
        struct Restore(Option<UploadControl>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CURRENT.with(|current| current.replace(self.0.take()));
            }
        }
        let _restore = Restore(CURRENT.with(|current| current.replace(Some(self.clone()))));
        work()
    }

    pub fn current() -> Self {
        CURRENT
            .with(|current| current.borrow().clone())
            .unwrap_or_else(|| Self::new(DEFAULT_UPLOAD_TIMEOUT, None))
    }

    pub fn check(&self) -> io::Result<()> {
        check_state(*self.0.state.borrow())
    }

    /// Renew only on actual progress, never on a timer or an unsuccessful quota probe.
    /// An expired or canceled upload cannot be revived.
    pub fn progress(&self) -> io::Result<()> {
        let mut result = Ok(());
        self.0.state.send_if_modified(|state| {
            result = check_state(*state);
            if result.is_err() {
                return false;
            }
            let deadline = cap_deadline(Instant::now() + self.0.timeout, self.0.hard_deadline);
            if deadline <= state.deadline {
                return false;
            }
            state.deadline = deadline;
            true
        });
        result
    }

    /// Bound a single blocking wait; callers recheck before consuming tokens.
    pub fn remaining(&self) -> io::Result<Duration> {
        let state = self.0.state.borrow();
        check_state(*state)?;
        Ok(state.deadline.saturating_duration_since(Instant::now()))
    }

    /// Wait for async I/O or quota sleep while observing cancellation and renewed deadlines.
    pub async fn run<T>(&self, future: impl Future<Output = T>) -> io::Result<T> {
        let mut state = self.0.state.subscribe();
        tokio::pin!(future);
        loop {
            let snapshot = *state.borrow_and_update();
            // A concurrent storage grant may have renewed the deadline since
            // the snapshot was read. Never expire on a stale watch value.
            self.check()?;
            tokio::select! {
                biased;
                value = &mut future => {
                    self.check()?;
                    return Ok(value);
                }
                _ = state.changed() => {},
                _ = tokio::time::sleep_until(snapshot.deadline) => {},
            }
        }
    }

    /// Preserve the first failure, including body errors that must not be queued
    /// behind paced data.
    pub fn fail(&self, kind: io::ErrorKind) {
        self.0.state.send_if_modified(|state| {
            if state.failure.is_some() {
                return false;
            }
            state.failure = Some(kind);
            true
        });
    }

    /// The request owner cancels detached storage or preparation on drop.
    pub fn cancel_on_drop(&self) -> UploadCancelGuard {
        UploadCancelGuard(Some(self.clone()))
    }
}

pub struct UploadCancelGuard(Option<UploadControl>);

impl UploadCancelGuard {
    pub fn disarm(mut self) {
        self.0.take();
    }
}

impl Drop for UploadCancelGuard {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            control.fail(io::ErrorKind::ConnectionAborted);
        }
    }
}

fn cap_deadline(deadline: Instant, hard: Option<Instant>) -> Instant {
    hard.map_or(deadline, |at| at.min(deadline))
}

fn check_state(state: State) -> io::Result<()> {
    if let Some(kind) = state.failure {
        return Err(io::Error::new(kind, "upload canceled or body failed"));
    }
    if Instant::now() >= state.deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "upload progress deadline exceeded",
        ));
    }
    Ok(())
}
