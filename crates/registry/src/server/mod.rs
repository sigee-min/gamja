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
use hyper::{Request, body::Incoming};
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

pub(crate) async fn manifest_bytes<B>(body: B, limit: usize) -> Result<Bytes>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    streaming::http::collect_limited_body(body, limit)
        .await
        .map_err(|err| Error::new(err.request_status(), "SIZE_INVALID", err.message()))
}

#[cfg(test)]
pub(crate) use tests::test_state;

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use http_body_util::{Full, StreamBody};
    use hyper::body::Frame;
    use model::{ObjectCondition, ObjectInfo, ObjectPage};
    use std::io::{Read, Write};

    #[tokio::test]
    async fn manifest_bytes_preserves_contiguous_allocation_at_limit() {
        let payload = Bytes::from(vec![0x42; 2 * 1024 * 1024]);
        let collected = manifest_bytes(Full::new(payload.clone()), payload.len())
            .await
            .unwrap();
        assert_eq!(collected, payload);
        assert_eq!(collected.as_ptr(), payload.as_ptr());

        let empty = manifest_bytes(Full::new(Bytes::new()), 0).await.unwrap();
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn manifest_bytes_enforces_known_and_streamed_size_limits() {
        let body = StreamBody::new(stream::iter([
            Ok::<_, std::io::Error>(Frame::data(Bytes::from_static(b"ab"))),
            Ok(Frame::data(Bytes::from_static(b"c"))),
        ]));
        assert_eq!(
            manifest_bytes(body, 3).await.unwrap(),
            Bytes::from_static(b"abc")
        );

        let known = Full::new(Bytes::from_static(b"abcd"));
        let streamed = StreamBody::new(stream::iter([
            Ok::<_, std::io::Error>(Frame::data(Bytes::from_static(b"abc"))),
            Ok(Frame::data(Bytes::from_static(b"d"))),
        ]));
        for err in [
            manifest_bytes(known, 3).await.unwrap_err(),
            manifest_bytes(streamed, 3).await.unwrap_err(),
        ] {
            assert_eq!(err.status, 413);
            assert_eq!(err.code, "SIZE_INVALID");
            assert_eq!(err.message, "HTTP body exceeds size limit");
        }
    }

    #[tokio::test]
    async fn manifest_bytes_rejects_failed_stream_after_partial_body() {
        let body = StreamBody::new(stream::iter([
            Ok(Frame::data(Bytes::from_static(b"abc"))),
            Err(std::io::Error::other("broken body")),
        ]));
        let err = manifest_bytes(body, 4).await.unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "SIZE_INVALID");
        assert_eq!(err.message, "HTTP body stream failed");
    }

    struct NoopObjects;
    impl ObjectService for NoopObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> DomainResult<ObjectInfo> {
            Err(model::Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> DomainResult<model::PutOutcome> {
            Err(model::Error::NotFound)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> DomainResult<()> {
            Err(model::Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> DomainResult<()> {
            Err(model::Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> DomainResult<ObjectPage> {
            Ok(ObjectPage {
                objects: vec![],
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> DomainResult<()> {
            Err(model::Error::NotFound)
        }
    }

    pub(crate) fn test_state() -> State {
        let config = Config::stateless(DatasetId(1));
        let client =
            PlatformTableClient::from_unified(Arc::new(contracts::test_support::MemTable::new()));
        let tables = RegistryTables::ensure(client).unwrap();
        State {
            workers: Arc::new(Semaphore::new(config.storage_workers)),
            embedded_requests: config
                .plane
                .is_none()
                .then(|| Arc::new(Semaphore::new(config.max_active_requests))),
            memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
            objects: Arc::new(NoopObjects),
            tables,
            config,
            auth: None,
            inflight_bytes: AtomicU64::new(0),

            closed: AtomicBool::new(false),
            uploads: KeyedLockTable::default(),
            repositories: KeyedLockTable::default(),
        }
    }

    #[test]
    fn state_encapsulates_inflight_closed_and_keyed_locks() {
        let state = test_state();

        assert_eq!(state.inflight_bytes(), 0);
        state.try_reserve_inflight(64, 100).unwrap();
        assert_eq!(state.inflight_bytes(), 64);
        assert!(state.try_reserve_inflight(37, 100).is_err());
        assert_eq!(state.inflight_bytes(), 64);
        state.try_reserve_inflight(36, 100).unwrap();
        assert_eq!(state.inflight_bytes(), 100);
        state.release_inflight(0);
        assert_eq!(state.inflight_bytes(), 100);
        state.release_inflight(100);
        assert_eq!(state.inflight_bytes(), 0);

        assert!(!state.is_closed());
        state.mark_closed();
        assert!(state.is_closed());

        let _u = state.lock_upload("upload-1");
        assert!(state.try_lock_upload("upload-1").is_none());
        assert!(state.try_lock_upload("upload-2").is_some());
        let _r = state.lock_repository("org/app");
        assert!(state.try_lock_repository("org/app").is_none());
        assert!(state.try_lock_repository("org/other").is_some());
    }
}
