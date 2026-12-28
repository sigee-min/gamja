mod locks;
mod router;
mod runtime;
pub(crate) mod spool;
use crate::{
    Authorizer,
    storage::{self, RegistryTables},
    wire::{self, Error, Reply, Result},
};
use bytes::Bytes;
use contracts::{ObjectService, table::PlatformTableClient};
use http_body_util::BodyExt;
use hyper::{
    Request,
    body::{Body as _, Incoming},
};
use locks::{KeyedLockGuard, KeyedLockTable};
use model::{DatasetId, Result as DomainResult};

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore};
mod config;
pub use config::{Config, MemoryReserve, PersistentState};
pub(crate) struct State {
    pub objects: Arc<dyn ObjectService>,
    pub tables: RegistryTables,
    pub config: Config,
    pub auth: Option<Arc<dyn Authorizer>>,
    pub workers: Arc<Semaphore>,
    pub embedded_requests: Option<Arc<Semaphore>>,
    pub memory: Arc<Semaphore>,
    /// Local in-flight bytes currently being received on this replica before durable commit.
    inflight_bytes: AtomicU64,
    closed: AtomicBool,
    uploads: KeyedLockTable,
    repositories: KeyedLockTable,
}

impl State {
    pub(crate) fn inflight_bytes(&self) -> u64 {
        self.inflight_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn durable_spool_counters(&self) -> Result<(u64, u64)> {
        let counters = storage::counters(self)?;
        Ok((counters.uploads, counters.bytes))
    }

    pub(crate) fn try_reserve_inflight(&self, size: u64, limit: u64) -> Result<()> {
        self.inflight_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(size).filter(|next| *next <= limit)
            })
            .map_err(|_| Error::busy())?;
        Ok(())
    }

    pub(crate) fn release_inflight(&self, size: u64) {
        if size > 0 {
            self.inflight_bytes.fetch_sub(size, Ordering::AcqRel);
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn lock_upload(&self, upload_id: &str) -> KeyedLockGuard<'_> {
        self.uploads.lock(upload_id)
    }

    pub(crate) fn try_lock_upload(&self, upload_id: &str) -> Option<KeyedLockGuard<'_>> {
        self.uploads.try_lock(upload_id)
    }

    pub(crate) fn lock_repository(&self, repo: &str) -> KeyedLockGuard<'_> {
        self.repositories.lock(repo)
    }

    pub(crate) fn try_lock_repository(&self, repo: &str) -> Option<KeyedLockGuard<'_>> {
        self.repositories.try_lock(repo)
    }

    pub(crate) fn authorizer(&self) -> Result<&dyn Authorizer> {
        self.auth
            .as_deref()
            .ok_or_else(|| Error::new(403, "DENIED", "registry authorization unavailable"))
    }
}
#[derive(Clone)]
pub struct Gateway {
    pub(crate) state: Arc<State>,
}
pub(crate) struct Memory {
    pub _local: tokio::sync::OwnedSemaphorePermit,
    pub _external: Option<Box<dyn Send>>,
}

pub(crate) fn init_state(
    persistent_state: PersistentState,
    config: Config,
    auth: Option<Arc<dyn Authorizer>>,
    eager: bool,
) -> DomainResult<Arc<State>> {
    let PersistentState { objects, tables } = persistent_state;
    config.validate()?;
    let tables = if eager {
        let ensured = RegistryTables::ensure(tables)?;
        let counters = storage::load_counters(&ensured)?;
        if counters.uploads > config.max_uploads || counters.bytes > config.max_spool_bytes {
            return Err(model::Error::ResourceExhausted(
                "registry persisted quota exceeds configured limits".into(),
            ));
        }
        ensured
    } else {
        RegistryTables::lazy(tables)
    };
    Ok(Arc::new(State {
        workers: Arc::new(Semaphore::new(config.storage_workers)),
        embedded_requests: config
            .plane
            .is_none()
            .then(|| Arc::new(Semaphore::new(config.max_active_requests))),
        memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
        objects,
        tables,
        config,
        auth,
        inflight_bytes: AtomicU64::new(0),

        closed: AtomicBool::new(false),
        uploads: KeyedLockTable::default(),
        repositories: KeyedLockTable::default(),
    }))
}

impl Gateway {
    /// Construct a stateless OCI Distribution gateway backed by [`PersistentState`].
    /// Multiple gateway replicas may concurrently share the same [`PersistentState`] without
    /// local disk directories or lock files.
    pub fn with_persistent_state(
        persistent_state: PersistentState,
        config: Config,
        auth: Arc<dyn Authorizer>,
    ) -> DomainResult<Self> {
        Ok(Self {
            state: init_state(persistent_state, config, Some(auth), true)?,
        })
    }

    pub fn new(
        objects: Arc<dyn ObjectService>,
        tables: PlatformTableClient,
        config: Config,
        auth: Arc<dyn Authorizer>,
    ) -> DomainResult<Self> {
        Self::with_persistent_state(PersistentState::new(objects, tables), config, auth)
    }

    pub(crate) async fn acquire_worker(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        if self.state.is_closed() {
            return Err(Error::busy());
        }
        let permit = self
            .state
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::busy())?;
        if self.state.is_closed() {
            return Err(Error::busy());
        }
        Ok(permit)
    }

    pub(crate) async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce(Arc<State>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self.acquire_worker().await?;
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(state)
        })
        .await
        .map_err(|_| Error::new(500, "UNKNOWN", "registry worker failed"))?
    }
    pub(crate) async fn json_memory(&self) -> Result<Memory> {
        self.json_memory_size(self.state.config.max_manifest_bytes * 4)
            .await
    }
    pub(crate) async fn json_memory_size(&self, size: usize) -> Result<Memory> {
        if size > self.state.config.manifest_memory_bytes {
            return Err(Error::busy());
        }
        let local = self
            .state
            .memory
            .clone()
            .acquire_many_owned(size as u32)
            .await
            .map_err(|_| Error::busy())?;
        let external = self
            .state
            .config
            .memory_reserve
            .as_ref()
            .map(|reserve| reserve(size))
            .transpose()?;
        Ok(Memory {
            _local: local,
            _external: external,
        })
    }
    pub(crate) async fn read_limited_body<E>(
        &self,
        body: Incoming,
        too_large: impl FnOnce() -> E,
    ) -> std::result::Result<(Bytes, Memory), E>
    where
        E: From<Error>,
    {
        let max_bytes = self.state.config.max_manifest_bytes;
        let upper = body.size_hint().upper().unwrap_or(max_bytes as u64);
        if upper > max_bytes as u64 {
            return Err(too_large());
        }
        let charge = (upper as usize * 4)
            .saturating_add(65536)
            .min(max_bytes * 4);
        let memory = self.json_memory_size(charge).await?;
        let bytes = streaming::http::collect_limited_body(body, max_bytes)
            .await
            .map_err(|err| Error::new(err.request_status(), "SIZE_INVALID", err.message()))?;
        Ok((bytes, memory))
    }
    pub(crate) fn location(&self, path: &str) -> String {
        self.state.config.public_origin.as_ref().map_or_else(
            || path.into(),
            |origin| format!("{}{path}", origin.trim_end_matches('/')),
        )
    }

    #[doc(hidden)]
    pub fn durable_spool_counters(&self) -> DomainResult<(u64, u64)> {
        Self::durable_spool_counters_across(&[self])
    }

    #[doc(hidden)]
    pub fn durable_spool_counters_across(gateways: &[&Self]) -> DomainResult<(u64, u64)> {
        let Some(first) = gateways.first() else {
            return Err(model::Error::invalid_input(
                "durable_spool_counters_across",
                "requires at least one gateway",
            ));
        };
        first
            .state
            .durable_spool_counters()
            .map_err(|err| model::Error::corruption(err.message))
    }
}

#[cfg(test)]
pub(crate) use tests::test_state;

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn test_state() -> State {
        let config = Config::stateless(DatasetId(1));
        let client =
            PlatformTableClient::from_unified(Arc::new(contracts_test_support::MemTable::new()));
        let tables = RegistryTables::ensure(client).unwrap();
        State {
            workers: Arc::new(Semaphore::new(config.storage_workers)),
            embedded_requests: config
                .plane
                .is_none()
                .then(|| Arc::new(Semaphore::new(config.max_active_requests))),
            memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
            objects: Arc::new(crate::console::tests::EmptyObjects),
            tables,
            config,
            auth: None,
            inflight_bytes: AtomicU64::new(0),

            closed: AtomicBool::new(false),
            uploads: KeyedLockTable::default(),
            repositories: KeyedLockTable::default(),
        }
    }
}
