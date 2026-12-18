//! Bounded per-key concurrency gate for blocking CSI operations.
use crate::config;
use parking_lot::Mutex;
use std::{collections::HashSet, hash::Hash, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::{Response, Status};

pub(crate) type Reply<T> = Result<Response<T>, Status>;

pub(crate) const MAX_CONCURRENT_CSI_OPS: usize = 16;

/// Canonical per-volume gate key so mixed-case hex IDs serialize identically.
pub(crate) fn volume_key(volume_id: &str) -> String {
    config::identity(volume_id)
        .map(config::hex)
        .unwrap_or_else(|_| volume_id.to_owned())
}

pub(crate) struct KeyGuard<K: Eq + Hash> {
    key: Option<K>,
    in_flight: Arc<Mutex<HashSet<K>>>,
    // Dropped after `Drop::drop` removes `key`, so permit availability implies key release.
    _permit: OwnedSemaphorePermit,
}

impl<K: Eq + Hash> Drop for KeyGuard<K> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.in_flight.lock().remove(&key);
        }
    }
}

pub(crate) struct KeyedGate<K> {
    in_flight: Arc<Mutex<HashSet<K>>>,
    permits: Arc<Semaphore>,
}

impl<K> KeyedGate<K> {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn default_bounded() -> Self {
        Self::new(MAX_CONCURRENT_CSI_OPS)
    }
}

impl<K: Eq + Hash + Clone + Send + 'static> KeyedGate<K> {
    pub fn try_acquire(&self, key: K, busy: &'static str) -> Result<KeyGuard<K>, Status> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::aborted(busy))?;
        let mut in_flight = self.in_flight.lock();
        if !in_flight.insert(key.clone()) {
            return Err(Status::aborted(busy));
        }
        Ok(KeyGuard {
            key: Some(key),
            in_flight: self.in_flight.clone(),
            _permit: permit,
        })
    }

    pub async fn run<U: Send + 'static>(
        &self,
        key: K,
        busy: &'static str,
        call: impl FnOnce() -> Result<U, Status> + Send + 'static,
    ) -> Reply<U> {
        let guard = self.try_acquire(key, busy)?;
        tokio::task::spawn_blocking(move || {
            // The operation owns per-key admission and global permit even if the RPC is cancelled.
            let _guard = guard;
            call()
        })
        .await
        .map_err(|_| Status::internal("CSI operation worker stopped"))?
        .map(Response::new)
    }
}
