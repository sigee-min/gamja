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
use parking_lot::{Mutex, MutexGuard, RwLock, RwLockReadGuard};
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
    pub requests: Arc<Semaphore>,
    pub memory: Arc<Semaphore>,
    /// Local in-flight bytes currently being received on this replica before durable commit.
    /// Authoritative cluster-wide staged quota lives in `StateStore` (`"control"`).
    inflight_bytes: AtomicU64,
    /// Bounded local spool-quota lease pre-reserved from `"control"` to avoid per-PATCH CAS contention.
    leased_spool_bytes: AtomicU64,
    spool_lease_lock: RwLock<()>,
    #[cfg(test)]
    mid_flush_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    spool_read_contended_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    closed: AtomicBool,
    uploads: KeyedLockTable,
    repositories: KeyedLockTable,
    counter: Mutex<()>,
}

const DEFAULT_SPOOL_LEASE_BATCH_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_SPOOL_LEASE_HIGH_WATER: u64 = 16 * 1024 * 1024;

impl State {
    pub(crate) fn inflight_bytes(&self) -> u64 {
        self.inflight_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn leased_spool_bytes(&self) -> u64 {
        self.leased_spool_bytes.load(Ordering::Acquire)
    }

    fn read_spool_lease(&self) -> RwLockReadGuard<'_, ()> {
        #[cfg(test)]
        if let Some(guard) = self.spool_lease_lock.try_read() {
            return guard;
        } else if let Some(hook) = self.spool_read_contended_hook.lock().clone() {
            hook();
        }
        self.spool_lease_lock.read()
    }

    pub(crate) fn durable_spool_counters(&self) -> Result<(u64, u64)> {
        let _lease = self.read_spool_lease();
        let counters = storage::counters(self)?;
        Ok((
            counters.uploads,
            counters.bytes.saturating_sub(self.leased_spool_bytes()),
        ))
    }

    fn spool_lease_batch_bytes(&self) -> u64 {
        DEFAULT_SPOOL_LEASE_BATCH_BYTES.min((self.config.max_spool_bytes / 8).max(1))
    }

    fn spool_lease_high_water(&self) -> u64 {
        DEFAULT_SPOOL_LEASE_HIGH_WATER.min((self.config.max_spool_bytes / 2).max(1))
    }

    fn try_take_leased_spool(&self, bytes: u64) -> bool {
        self.leased_spool_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_sub(bytes)
            })
            .is_ok()
    }

    pub(crate) fn reserve_spool_quota(&self, bytes: u64) -> Result<()> {
        if bytes == 0 || self.try_take_leased_spool(bytes) {
            return Ok(());
        }
        let _refill = self.spool_lease_lock.write();
        if self.try_take_leased_spool(bytes) {
            return Ok(());
        }
        let desired_batch = self.spool_lease_batch_bytes().max(bytes);
        let _counter = self.lock_counter();
        if storage::reserve_spool_bytes(&self.tables, desired_batch, self.config.max_spool_bytes)
            .is_ok()
        {
            let remainder = desired_batch - bytes;
            if remainder > 0 {
                self.leased_spool_bytes
                    .fetch_add(remainder, Ordering::AcqRel);
            }
            return Ok(());
        }
        for _ in 0..8 {
            let counters = storage::counters(self)?;
            let avail = self.config.max_spool_bytes.saturating_sub(counters.bytes);
            if avail < bytes {
                return Err(Error::busy());
            }
            let grant = desired_batch.min(avail).max(bytes);
            match storage::reserve_spool_bytes(&self.tables, grant, self.config.max_spool_bytes) {
                Ok(()) => {
                    let remainder = grant - bytes;
                    if remainder > 0 {
                        self.leased_spool_bytes
                            .fetch_add(remainder, Ordering::AcqRel);
                    }
                    return Ok(());
                }
                Err(model::Error::Conflict(_)) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::busy())
    }

    pub(crate) fn release_spool_quota(&self, bytes: u64) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let prev = self.leased_spool_bytes.fetch_add(bytes, Ordering::AcqRel);
        let total = prev.saturating_add(bytes);
        let high_water = self.spool_lease_high_water();
        if total > high_water {
            let target = self.spool_lease_batch_bytes().min(high_water);
            self.flush_spool_lease_to(target)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn set_mid_flush_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.mid_flush_hook.lock() = hook;
    }

    #[cfg(test)]
    fn set_spool_read_contended_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.spool_read_contended_hook.lock() = hook;
    }

    pub(crate) fn flush_spool_lease(&self) -> Result<()> {
        self.flush_spool_lease_to(0)
    }

    fn flush_spool_lease_to(&self, target_keep: u64) -> Result<()> {
        let _refill = self.spool_lease_lock.write();
        let mut returned = 0u64;
        let _ = self
            .leased_spool_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let excess = cur.saturating_sub(target_keep);
                returned = excess;
                (excess > 0).then_some(cur - excess)
            });
        if returned == 0 {
            return Ok(());
        }
        #[cfg(test)]
        if let Some(hook) = self.mid_flush_hook.lock().clone() {
            hook();
        }
        let _counter = self.lock_counter();
        match storage::release_spool_bytes(&self.tables, returned) {
            Ok(()) => Ok(()),
            Err(model::Error::Conflict(_)) => {
                self.leased_spool_bytes
                    .fetch_add(returned, Ordering::AcqRel);
                Err(Error::new(500, "UNKNOWN", "spool lease quota underflow"))
            }
            Err(error @ model::Error::OutcomeUnknown(_)) => Err(error.into()),
            Err(error) => {
                self.leased_spool_bytes
                    .fetch_add(returned, Ordering::AcqRel);
                Err(error.into())
            }
        }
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

    pub(crate) fn lock_counter(&self) -> MutexGuard<'_, ()> {
        self.counter.lock()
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
        requests: Arc::new(Semaphore::new(config.max_active_requests)),
        memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
        objects,
        tables,
        config,
        auth,
        inflight_bytes: AtomicU64::new(0),
        leased_spool_bytes: AtomicU64::new(0),
        spool_lease_lock: RwLock::new(()),
        #[cfg(test)]
        mid_flush_hook: Mutex::new(None),
        #[cfg(test)]
        spool_read_contended_hook: Mutex::new(None),
        closed: AtomicBool::new(false),
        uploads: KeyedLockTable::default(),
        repositories: KeyedLockTable::default(),
        counter: Mutex::new(()),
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

    pub(crate) async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce(Arc<State>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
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
        let mut sorted: Vec<&Self> = gateways.to_vec();
        sorted.sort_by_key(|g| Arc::as_ptr(&g.state) as usize);
        sorted.dedup_by_key(|g| Arc::as_ptr(&g.state) as usize);
        let _guards: Vec<_> = sorted.iter().map(|g| g.state.read_spool_lease()).collect();
        let Some(first) = sorted.first() else {
            return Err(model::Error::invalid_input(
                "durable_spool_counters_across",
                "requires at least one gateway",
            ));
        };
        let counters =
            storage::counters(&first.state).map_err(|err| model::Error::corruption(err.message))?;
        let leased: u64 = sorted.iter().map(|g| g.state.leased_spool_bytes()).sum();
        let durable_bytes = counters.bytes.checked_sub(leased).ok_or_else(|| {
            model::Error::corruption("spool lease exceeded durable control counter")
        })?;
        Ok((counters.uploads, durable_bytes))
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
            requests: Arc::new(Semaphore::new(config.max_active_requests)),
            memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
            objects: Arc::new(NoopObjects),
            tables,
            config,
            auth: None,
            inflight_bytes: AtomicU64::new(0),
            leased_spool_bytes: AtomicU64::new(0),
            spool_lease_lock: RwLock::new(()),
            #[cfg(test)]
            mid_flush_hook: Mutex::new(None),
            #[cfg(test)]
            spool_read_contended_hook: Mutex::new(None),
            closed: AtomicBool::new(false),
            uploads: KeyedLockTable::default(),
            repositories: KeyedLockTable::default(),
            counter: Mutex::new(()),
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
        let _c = state.lock_counter();
    }

    fn assert_reader_blocks_until_flush_completes<F>(state: Arc<State>, read_counters: F)
    where
        F: FnOnce() -> (u64, u64) + Send + 'static,
    {
        state.reserve_spool_quota(128 * 1024).unwrap();
        assert_eq!(state.durable_spool_counters().unwrap(), (0, 128 * 1024));
        state.release_spool_quota(128 * 1024).unwrap();
        assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
        assert!(state.leased_spool_bytes() > 0);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        state.set_mid_flush_hook(Some(Arc::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.lock().recv().unwrap();
        })));

        let flusher_state = state.clone();
        let flusher = std::thread::spawn(move || flusher_state.flush_spool_lease().unwrap());

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("flush should pause right between lease decrement and control counter release");
        assert_eq!(
            state.leased_spool_bytes(),
            0,
            "lease should already be decremented while flush is paused"
        );

        let (contended_tx, contended_rx) = std::sync::mpsc::channel();
        state.set_spool_read_contended_hook(Some(Arc::new(move || {
            contended_tx.send(()).unwrap();
        })));

        let (reader_done_tx, reader_done_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let snapshot = read_counters();
            reader_done_tx.send(snapshot).unwrap();
        });

        contended_rx
            .recv_timeout(Duration::from_secs(5))
            .expect(
                "concurrent counter reader must observe spool_lease_lock contention while flush is paused",
            );
        assert!(
            matches!(
                reader_done_rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ),
            "concurrent counter reader must remain blocked until in-flight flush completes"
        );

        release_tx.send(()).unwrap();
        let snapshot = reader_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reader should unblock after flush finishes");
        assert_eq!(snapshot, (0, 0));

        flusher.join().unwrap();
        reader.join().unwrap();
        state.set_spool_read_contended_hook(None);
        state.set_mid_flush_hook(None);
        assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
    }

    #[test]
    fn durable_spool_counters_never_observes_mid_flush_split_update() {
        let state = Arc::new(test_state());
        let reader_state = state.clone();
        assert_reader_blocks_until_flush_completes(state.clone(), move || {
            reader_state.durable_spool_counters().unwrap()
        });

        let gw = Gateway {
            state: state.clone(),
        };
        assert_reader_blocks_until_flush_completes(state, move || {
            Gateway::durable_spool_counters_across(&[&gw]).unwrap()
        });
    }
}
