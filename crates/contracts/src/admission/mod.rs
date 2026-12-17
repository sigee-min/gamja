//! Node-local credits. This gate bounds requests and their buffer footprint without
//! allocating buffers or changing the underlying Store's actual memory budget.

mod budget;
mod credit;
#[cfg(test)]
mod tests;

pub use credit::Credit;

use model::{Error, Result, io::Class};
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering, fence},
    },
    time::Instant,
};

pub(super) const FOREGROUND: [Class; 3] = [Class::Block, Class::S3, Class::Nfs];

#[repr(align(64))]
#[derive(Default)]
pub(super) struct Padded<T>(pub(super) T);

pub struct Credits {
    pub(super) requests: usize,
    pub(super) bytes: usize,
    pub(super) enabled: [bool; FOREGROUND.len()],
    pub(super) protected_requests: usize,
    pub(super) protected_bytes: usize,
    pub(super) effective_requests: Padded<AtomicUsize>,
    pub(super) effective_bytes: Padded<AtomicUsize>,
    pub(super) total_requests: Padded<AtomicUsize>,
    pub(super) total_bytes: Padded<AtomicUsize>,
    pub(super) peak_requests: Padded<AtomicUsize>,
    pub(super) peak_bytes: Padded<AtomicUsize>,
    pub(super) classes: [Padded<ClassAtomics>; 6],
    pub(super) synchronous_waiters: Padded<AtomicUsize>,
    sync_wait_mutex: Mutex<()>,
    changed: Condvar,
    #[cfg(feature = "async-admission")]
    pub(super) released: tokio::sync::watch::Sender<()>,
    #[cfg(feature = "async-admission")]
    pub(super) async_waiters: Padded<AtomicUsize>,
}

#[derive(Clone, Copy, Default, Debug, serde::Serialize)]
pub struct ClassStats {
    pub accepted: u64,
    pub denied: u64,
    pub requests: usize,
    pub bytes: usize,
    pub admission_wait_ns: u64,
}

#[derive(Default)]
pub(super) struct ClassAtomics {
    pub(super) requests: AtomicUsize,
    pub(super) bytes: AtomicUsize,
    pub(super) accepted: AtomicU64,
    pub(super) denied: AtomicU64,
    pub(super) admission_wait_ns: AtomicU64,
}

#[derive(Debug, serde::Serialize)]
pub struct CreditStats {
    pub max_requests: usize,
    pub max_bytes: usize,
    pub peak_requests: usize,
    pub peak_bytes: usize,
    pub classes: [ClassStats; 6],
}

impl Credits {
    pub fn new(
        requests: usize,
        bytes: usize,
        start_bytes: usize,
        enabled: [bool; FOREGROUND.len()],
    ) -> Result<Arc<Self>> {
        if requests == 0 || bytes == 0 || start_bytes == 0 {
            return Err(Error::InvalidArgument(
                "node credit limits must be positive".into(),
            ));
        }
        let enabled_count = enabled.iter().filter(|active| **active).count();
        let classes = enabled_count.max(1);
        let protected_requests = usize::from(requests >= classes);
        let protected_bytes = start_bytes.min(bytes / classes);
        Ok(Arc::new(Self {
            requests,
            bytes,
            enabled,
            protected_requests,
            protected_bytes,
            effective_requests: Padded(AtomicUsize::new(enabled_count * protected_requests)),
            effective_bytes: Padded(AtomicUsize::new(enabled_count * protected_bytes)),
            total_requests: Padded::default(),
            total_bytes: Padded::default(),
            peak_requests: Padded::default(),
            peak_bytes: Padded::default(),
            classes: Default::default(),
            synchronous_waiters: Padded::default(),
            sync_wait_mutex: Mutex::new(()),
            changed: Condvar::new(),
            #[cfg(feature = "async-admission")]
            released: tokio::sync::watch::Sender::new(()),
            #[cfg(feature = "async-admission")]
            async_waiters: Padded::default(),
        }))
    }

    /// Maximum simultaneous starts this class could occupy under the original gate.
    pub fn class_launch_capacity(&self, class: Class) -> usize {
        let peer_floors = FOREGROUND
            .into_iter()
            .zip(self.enabled)
            .filter(|&(peer, enabled)| enabled && peer != class)
            .count()
            * self.protected_requests;
        self.requests.saturating_sub(peer_floors)
    }

    pub fn acquire(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
    ) -> Result<Credit> {
        self.take(class, requests, bytes)?;
        Ok(self.lease(class, requests, bytes))
    }

    pub fn acquire_until(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_until(class, 1, bytes, deadline)
    }

    pub fn reserve_bytes_until(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_until(class, 0, bytes, deadline)
    }

    fn acquire_weighted_until(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Credit> {
        if self.grant(class, requests, bytes) {
            return Ok(self.lease(class, requests, bytes));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return self.deny(class);
        }
        let start = Instant::now();
        let mut guard = self.sync_wait_mutex.lock();
        let _waiter = WaiterGuard::enter(&self.synchronous_waiters.0);
        // Ensure waiter registration is visible before the re-check loads freed credits.
        fence(Ordering::SeqCst);
        loop {
            if self.grant_holding_sync_lock(class, requests, bytes, &guard) {
                self.record_wait(class, start);
                return Ok(self.lease(class, requests, bytes));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            self.changed.wait_for(&mut guard, remaining);
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                break;
            }
        }
        self.record_wait(class, start);
        self.deny(class)
    }

    #[cfg(feature = "async-admission")]
    pub async fn acquire_async(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_async(class, 1, bytes, deadline).await
    }

    #[cfg(feature = "async-admission")]
    pub async fn reserve_bytes_async(
        self: &Arc<Self>,
        class: Class,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        self.acquire_weighted_async(class, 0, bytes, deadline).await
    }

    #[cfg(feature = "async-admission")]
    async fn acquire_weighted_async(
        self: &Arc<Self>,
        class: Class,
        requests: usize,
        bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Credit> {
        if self.grant(class, requests, bytes) {
            return Ok(self.lease(class, requests, bytes));
        }
        if tokio::time::Instant::now() >= deadline {
            return self.deny(class);
        }
        let start = Instant::now();
        let _waiter = WaiterGuard::enter(&self.async_waiters.0);
        // Subscribe after registering async_waiters and re-check after fence, so no release is missed.
        let mut released = self.released.subscribe();
        fence(Ordering::SeqCst);
        loop {
            if self.grant(class, requests, bytes) {
                self.record_wait(class, start);
                return Ok(self.lease(class, requests, bytes));
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let _ = tokio::time::timeout_at(deadline, released.changed()).await;
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        self.record_wait(class, start);
        self.deny(class)
    }

    fn lease(self: &Arc<Self>, class: Class, requests: usize, bytes: usize) -> Credit {
        Credit::new(self.clone(), class, requests, bytes)
    }

    pub(super) fn take(&self, class: Class, requests: usize, bytes: usize) -> Result<()> {
        if self.grant(class, requests, bytes) {
            return Ok(());
        }
        self.deny(class)
    }

    /// Speculative lookahead uses only available credits and reports no request rejection.
    pub fn reserve_available(
        self: &Arc<Self>,
        class: Class,
        maximum: usize,
        bytes_per_request: usize,
    ) -> Option<(usize, Credit)> {
        loop {
            let (requests, bytes) = self.available_for(class);
            let count = maximum
                .min(requests)
                .min(bytes.checked_div(bytes_per_request).unwrap_or(usize::MAX));
            if count == 0 {
                return None;
            }
            let total_bytes = count * bytes_per_request;
            if self.try_reserve_inner(
                class,
                count,
                total_bytes,
                false,
                budget::SyncLockState::Unlocked,
            ) {
                return Some((count, self.lease(class, count, total_bytes)));
            }
        }
    }

    /// A queued frame can reuse the current connection's serial execution slot.
    pub fn try_reserve_bytes(self: &Arc<Self>, class: Class, bytes: usize) -> Option<Credit> {
        self.grant(class, 0, bytes)
            .then(|| self.lease(class, 0, bytes))
    }

    pub fn stats(&self) -> CreditStats {
        let mut classes = [ClassStats::default(); 6];
        for (dst, src) in classes.iter_mut().zip(&self.classes) {
            let row = &src.0;
            *dst = ClassStats {
                accepted: row.accepted.load(Ordering::Relaxed),
                denied: row.denied.load(Ordering::Relaxed),
                requests: row.requests.load(Ordering::Acquire),
                bytes: row.bytes.load(Ordering::Acquire),
                admission_wait_ns: row.admission_wait_ns.load(Ordering::Relaxed),
            };
        }
        CreditStats {
            max_requests: self.requests,
            max_bytes: self.bytes,
            peak_requests: self.peak_requests.0.load(Ordering::Acquire),
            peak_bytes: self.peak_bytes.0.load(Ordering::Acquire),
            classes,
        }
    }

    pub(super) fn notify_waiters(&self) {
        // Pair with the waiter's fence(SeqCst) after waiter-count registration.
        fence(Ordering::SeqCst);
        if self.synchronous_waiters.0.load(Ordering::Acquire) != 0 {
            let _guard = self.sync_wait_mutex.lock();
            self.changed.notify_all();
        }
        #[cfg(feature = "async-admission")]
        if self.async_waiters.0.load(Ordering::Acquire) != 0 {
            self.released.send_replace(());
        }
    }

    pub(super) fn notify_waiters_holding_sync_lock(&self, _guard: &MutexGuard<'_, ()>) {
        // Pair with waiters' fence(SeqCst) after waiter-count registration.
        // Caller already holds `sync_wait_mutex`, so notify directly without re-locking.
        fence(Ordering::SeqCst);
        self.changed.notify_all();
        #[cfg(feature = "async-admission")]
        if self.async_waiters.0.load(Ordering::Acquire) != 0 {
            self.released.send_replace(());
        }
    }

    fn deny<T>(&self, class: Class) -> Result<T> {
        self.classes[class as usize]
            .0
            .denied
            .fetch_add(1, Ordering::Relaxed);
        Err(Error::ResourceExhausted(
            "node request or byte credits are busy".into(),
        ))
    }

    fn record_wait(&self, class: Class, since: Instant) {
        let wait = since.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        if wait != 0 {
            self.classes[class as usize]
                .0
                .admission_wait_ns
                .fetch_add(wait, Ordering::Relaxed);
        }
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}
