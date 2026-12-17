//! Per-request (per-HTTP/2-stream) response deadline shared by the streaming gateways.
//!
//! [`DeadlineBody`] bounds a response body by an absolute deadline with an independent
//! watchdog: once the deadline passes it drops the wrapped body (its producer: a storage read
//! task, a blob reader, a request I/O lease) and releases the request [`DeadlineLease`] (its
//! admission permit) whether or not hyper still polls the body. Hyper only polls a body it can
//! send, so a client that stopped reading (a full HTTP/1.1 socket or an exhausted HTTP/2 stream
//! window) would otherwise pin both past the deadline. The next poll after expiry fails with
//! `TimedOut`, resetting only that stream.
//!
//! A bounded, gateway-generated error payload (a deadline `408`/`RequestTimeout`, overload)
//! is wrapped with a fresh [`GENERATED_ERROR_WRITE_BUDGET`] instead of the request deadline,
//! which has usually already expired when it is built, so it still reaches the client.

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::OwnedSemaphorePermit,
    time::{Instant, Sleep},
};

/// Write budget for a bounded, gateway-generated error response, measured from when it is
/// built (never from the request deadline that produced it).
pub const GENERATED_ERROR_WRITE_BUDGET: Duration = Duration::from_secs(5);

/// Request-scoped resources a [`DeadlineBody`] holds until its body ends, fails, is dropped
/// (stream reset), or expires.
pub trait DeadlineLease: Send + Sync + 'static {
    /// Called exactly once; `completed` is `true` only when the body was fully produced.
    fn release(&self, completed: bool);
}

/// [`DeadlineLease`] over one admission permit.
pub struct PermitLease(Mutex<Option<OwnedSemaphorePermit>>);

impl PermitLease {
    pub fn new(permit: Option<OwnedSemaphorePermit>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(permit)))
    }
}

impl DeadlineLease for PermitLease {
    fn release(&self, _completed: bool) {
        drop(self.0.lock().take());
    }
}

/// Shared slot for the wrapped body so the watchdog can drop it while hyper is not polling.
type Slot<B> = Arc<Mutex<Option<Pin<Box<B>>>>>;

/// The lease, shared by the body and its watchdog and released by whichever finishes first.
type LeaseSlot = Arc<Mutex<Option<Arc<dyn DeadlineLease>>>>;

fn release_once(slot: &LeaseSlot, completed: bool) {
    let lease = slot.lock().take();
    if let Some(lease) = lease {
        lease.release(completed);
    }
}

/// Response body bounded by an absolute deadline; see the module docs.
pub struct DeadlineBody<B> {
    inner: Slot<B>,
    expiry: Pin<Box<Sleep>>,
    watchdog: tokio::task::AbortHandle,
    lease: LeaseSlot,
    done: bool,
}

impl<B> DeadlineBody<B>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: From<io::Error>,
{
    /// Bound `inner` by `deadline`, releasing `lease` when the body finishes or expires.
    /// Must be called inside a Tokio runtime (it spawns the watchdog).
    pub fn new(inner: B, deadline: Instant, lease: Arc<dyn DeadlineLease>) -> Self {
        let inner: Slot<B> = Arc::new(Mutex::new(Some(Box::pin(inner))));
        let lease: LeaseSlot = Arc::new(Mutex::new(Some(lease)));
        let watchdog = {
            let inner = Arc::downgrade(&inner);
            let lease = Arc::clone(&lease);
            tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                if let Some(inner) = inner.upgrade() {
                    let expired = inner.lock().take();
                    drop(expired);
                }
                release_once(&lease, false);
            })
            .abort_handle()
        };
        Self {
            inner,
            expiry: Box::pin(tokio::time::sleep_until(deadline)),
            watchdog,
            lease,
            done: false,
        }
    }

    /// Wrap a bounded, gateway-generated error payload: `lease` (the request's permit and I/O)
    /// is released at once and the payload gets its own [`GENERATED_ERROR_WRITE_BUDGET`].
    pub fn generated(inner: B, lease: Arc<dyn DeadlineLease>) -> Self {
        lease.release(false);
        Self::new(
            inner,
            Instant::now() + GENERATED_ERROR_WRITE_BUDGET,
            Arc::new(NoLease),
        )
    }

    fn timed_out(&mut self) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        self.finish(false);
        Poll::Ready(Some(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "request deadline exceeded",
        )
        .into())))
    }
}

/// Lease with nothing to release (a generated error payload owns no request resources).
struct NoLease;

impl DeadlineLease for NoLease {
    fn release(&self, _completed: bool) {}
}

impl<B> Body for DeadlineBody<B>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: From<io::Error>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        if this.expiry.as_mut().poll(cx).is_ready() {
            return this.timed_out();
        }
        let mut slot = this.inner.lock();
        let Some(inner) = slot.as_mut() else {
            drop(slot);
            return this.timed_out();
        };
        let result = inner.as_mut().poll_frame(cx);
        let ended = inner.is_end_stream();
        drop(slot);
        match &result {
            Poll::Ready(None) => this.finish(true),
            Poll::Ready(Some(Err(_))) => this.finish(false),
            Poll::Ready(Some(Ok(_))) if ended => this.finish(true),
            _ => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.done
            || self
                .inner
                .lock()
                .as_ref()
                .is_some_and(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .lock()
            .as_ref()
            .map_or_else(SizeHint::default, |b| b.size_hint())
    }
}

impl<B> DeadlineBody<B> {
    /// Release the producer, the watchdog and the lease exactly once.
    fn finish(&mut self, completed: bool) {
        if !self.done {
            self.done = true;
            self.watchdog.abort();
            let inner = self.inner.lock().take();
            drop(inner);
            release_once(&self.lease, completed);
        }
    }
}

impl<B> Drop for DeadlineBody<B> {
    fn drop(&mut self) {
        self.finish(false);
    }
}

