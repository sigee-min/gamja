#![forbid(unsafe_code)]
//! WebDAV protocol over the native file-share port. No host paths or independent file copies.
mod filesystem;
mod locking;
mod request;
use auth::{
    user::storage::{Node, Storage},
    webdav::{Context, Service, Work},
};

/// Typed dispatch classification for WebDAV storage nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl FileKind {
    pub(crate) fn of(node: &Node) -> Self {
        match node.kind.as_str() {
            "file" => Self::File,
            "directory" => Self::Directory,
            "symlink" => Self::Symlink,
            _ => Self::Other,
        }
    }

    pub(crate) fn of_opt(node: Option<&Node>) -> Option<Self> {
        node.map(Self::of)
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }

    pub(crate) const fn is_dir(self) -> bool {
        matches!(self, Self::Directory)
    }

    pub(crate) const fn is_file(self) -> bool {
        matches!(self, Self::File)
    }

    pub(crate) const fn is_symlink(self) -> bool {
        matches!(self, Self::Symlink)
    }

    pub(crate) fn resource_path(self, path: &str) -> String {
        match self {
            Self::Directory if !path.is_empty() => format!("{path}/"),
            _ => path.to_owned(),
        }
    }

    pub(crate) const fn read_action(self) -> &'static str {
        match self {
            Self::Directory => "list",
            Self::File | Self::Symlink | Self::Other => "get",
        }
    }
}
use bytes::Bytes;
use contracts::table::PlatformTableClient;
use http_body_util::BodyExt;
use model::{Error, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
#[derive(Clone)]
pub struct Config {
    pub max_file_bytes: u64,
    pub memory_reserve: Option<Arc<auth::MemoryReserve>>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            max_file_bytes: 1 << 40,
            memory_reserve: None,
        }
    }
}
struct State {
    files: Arc<dyn Storage>,
    tables: PlatformTableClient,
    config: Config,
    requests: Arc<Semaphore>,
    workers: Arc<Semaphore>,
    transfers: Arc<Semaphore>,
    closing: AtomicBool,
    lock_stripes: Vec<Arc<tokio::sync::Mutex<()>>>,
    operations: Arc<tokio::sync::RwLock<()>>,
    paths: Vec<Arc<tokio::sync::Mutex<()>>>,
}
#[derive(Clone)]
pub struct Gateway(Arc<State>);
impl Gateway {
    pub const REQUEST_CAPACITY: usize = 4;
    pub fn new(
        files: Arc<dyn Storage>,
        tables: PlatformTableClient,
        config: Config,
    ) -> Result<Self> {
        if config.max_file_bytes == 0 || config.max_file_bytes > i64::MAX as u64 {
            return Err(Error::InvalidArgument("invalid DAV file limit".into()));
        }
        Ok(Self(Arc::new(State {
            files,
            tables,
            config,
            requests: Arc::new(Semaphore::new(State::REQUEST_LANE_CAPACITY as usize)),
            workers: Arc::new(Semaphore::new(State::WORKER_LANE_CAPACITY as usize)),
            transfers: Arc::new(Semaphore::new(State::TRANSFER_LANE_CAPACITY as usize)),
            closing: AtomicBool::new(false),
            lock_stripes: (0..64)
                .map(|_| Arc::new(tokio::sync::Mutex::new(())))
                .collect(),
            operations: Arc::new(tokio::sync::RwLock::new(())),
            paths: (0..64)
                .map(|_| Arc::new(tokio::sync::Mutex::new(())))
                .collect(),
        })))
    }
}
impl State {
    const REQUEST_LANE_CAPACITY: u32 = Gateway::REQUEST_CAPACITY as u32;
    const WORKER_LANE_CAPACITY: u32 = 2;
    const TRANSFER_LANE_CAPACITY: u32 = 2;

    fn lock_stripe(&self, scope_key: &str, path: &str) -> Arc<tokio::sync::Mutex<()>> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        scope_key.hash(&mut h);
        path.hash(&mut h);
        let idx = (h.finish() as usize) & (self.lock_stripes.len() - 1);
        Arc::clone(&self.lock_stripes[idx])
    }

    async fn work<T: Send + 'static>(
        self: &Arc<Self>,
        job: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("DAV is draining".into()));
        }
        let permit = self
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::ResourceExhausted("DAV workers closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|_| Error::ResourceExhausted("DAV worker failed".into()))?
    }
}
impl Service for Gateway {
    fn handle(&self, request: hyper::Request<hyper::body::Incoming>, context: Context) -> Work {
        let state = self.0.clone();
        Box::pin(async move { request::handle(state, request, context).await })
    }
    fn quiesce(
        &self,
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        self.0.closing.store(true, Ordering::Release);
        Box::pin(async move {
            tokio::time::timeout(timeout, async {
                let _requests = self
                    .0
                    .requests
                    .clone()
                    .acquire_many_owned(State::REQUEST_LANE_CAPACITY)
                    .await
                    .map_err(|_| Error::ResourceExhausted("DAV request lane closed".into()))?;
                let _transfers = self
                    .0
                    .transfers
                    .clone()
                    .acquire_many_owned(State::TRANSFER_LANE_CAPACITY)
                    .await
                    .map_err(|_| Error::ResourceExhausted("DAV transfer lane closed".into()))?;
                let _workers = self
                    .0
                    .workers
                    .clone()
                    .acquire_many_owned(State::WORKER_LANE_CAPACITY)
                    .await
                    .map_err(|_| Error::ResourceExhausted("DAV metadata lane closed".into()))?;
                Ok(())
            })
            .await
            .map_err(|_| Error::ResourceExhausted("DAV work did not drain".into()))?
        })
    }
}
fn response(status: u16, text: impl Into<Bytes>) -> auth::webdav::Reply {
    let mut r = hyper::Response::new(
        http_body_util::Full::new(text.into())
            .map_err(|e| match e {})
            .boxed_unsync(),
    );
    *r.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    r.headers_mut()
        .insert("cache-control", http::HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::user::storage::{Directory, MoveOutcome, Share};
    use contracts::test_support::MemTable;
    use std::io::{Read, Write};

    struct UnusedStorage;

    impl Storage for UnusedStorage {
        fn share(&self, _: &str) -> Result<Arc<Share>> {
            Err(Error::NotFound)
        }
        fn shares(&self) -> Result<Vec<Share>> {
            Ok(Vec::new())
        }
        fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn stat(&self, _: &str, _: &str) -> Result<Node> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn Write) -> Result<()> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn upload(&self, _: &str, _: &str, _: &mut dyn Read) -> Result<Node> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn mkdir(&self, _: &str, _: &str) -> Result<()> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn copy(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &AtomicBool,
        ) -> Result<Node> {
            Err(Error::InvalidArgument("unused".into()))
        }
        fn move_item(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &AtomicBool,
        ) -> Result<MoveOutcome> {
            Err(Error::InvalidArgument("unused".into()))
        }
    }

    fn test_gateway() -> Gateway {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        Gateway::new(Arc::new(UnusedStorage), tables, Config::default()).unwrap()
    }

    fn acquire_all_permits(
        lane: &Arc<Semaphore>,
        capacity: u32,
    ) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        let permits: Vec<_> = (0..capacity)
            .map(|_| lane.clone().try_acquire_owned().unwrap())
            .collect();
        assert_eq!(lane.available_permits(), 0);
        assert!(lane.clone().try_acquire_owned().is_err());
        permits
    }

    fn node(kind: &str) -> Node {
        Node {
            name: "n".into(),
            kind: kind.into(),
            size: 0,
            modified_unix_seconds: 0,
            mode: 0o644,
            uid: 0,
            gid: 0,
            version: "v1".into(),
        }
    }

    #[test]
    fn file_kind_dispatch_is_exhaustive_and_consistent() {
        assert!(FileKind::of(&node("file")).is_file());
        assert!(!FileKind::of(&node("file")).is_dir());
        assert_eq!(FileKind::of(&node("file")).read_action(), "get");
        assert_eq!(FileKind::of(&node("file")).resource_path("a/b"), "a/b");

        let dir = FileKind::of(&node("directory"));
        assert!(dir.is_dir() && !dir.is_file() && !dir.is_symlink());
        assert_eq!(dir.read_action(), "list");
        assert_eq!(dir.resource_path("a/b"), "a/b/");
        assert_eq!(dir.resource_path(""), "");

        let sym = FileKind::of(&node("symlink"));
        assert!(sym.is_symlink() && !sym.is_dir() && !sym.is_file());

        let other = FileKind::of(&node("fifo"));
        assert_eq!(other, FileKind::Other);
        assert!(!other.is_dir() && !other.is_file() && !other.is_symlink());
    }

    #[tokio::test]
    async fn quiesce_waits_for_all_occupied_lanes_before_completing() {
        let gw = test_gateway();
        let mut req_permits = acquire_all_permits(&gw.0.requests, State::REQUEST_LANE_CAPACITY);
        let mut transfer_permits =
            acquire_all_permits(&gw.0.transfers, State::TRANSFER_LANE_CAPACITY);
        let mut worker_permits = acquire_all_permits(&gw.0.workers, State::WORKER_LANE_CAPACITY);

        let quiesce = gw.quiesce(Duration::from_secs(5));
        tokio::pin!(quiesce);
        assert!(gw.0.closing.load(Ordering::Acquire));
        assert!(matches!(
            gw.0.work(|| Ok(())).await,
            Err(Error::ResourceExhausted(ref msg)) if msg.contains("DAV is draining")
        ));
        assert!(futures_util::poll!(&mut quiesce).is_pending());

        // Partial release of request permits must not satisfy drain.
        req_permits.drain(..(State::REQUEST_LANE_CAPACITY as usize - 1));
        assert!(futures_util::poll!(&mut quiesce).is_pending());
        req_permits.clear();
        assert!(futures_util::poll!(&mut quiesce).is_pending());
        assert_eq!(gw.0.requests.available_permits(), 0);

        // Partial release of transfer permits must not satisfy drain.
        transfer_permits.drain(..(State::TRANSFER_LANE_CAPACITY as usize - 1));
        assert!(futures_util::poll!(&mut quiesce).is_pending());
        transfer_permits.clear();
        assert!(futures_util::poll!(&mut quiesce).is_pending());
        assert_eq!(gw.0.transfers.available_permits(), 0);

        // Partial release of worker permits must not satisfy drain.
        worker_permits.drain(..(State::WORKER_LANE_CAPACITY as usize - 1));
        assert!(futures_util::poll!(&mut quiesce).is_pending());
        worker_permits.clear();

        quiesce.await.unwrap();
        assert_eq!(
            gw.0.requests.available_permits(),
            State::REQUEST_LANE_CAPACITY as usize
        );
        assert_eq!(
            gw.0.transfers.available_permits(),
            State::TRANSFER_LANE_CAPACITY as usize
        );
        assert_eq!(
            gw.0.workers.available_permits(),
            State::WORKER_LANE_CAPACITY as usize
        );
    }

    #[tokio::test]
    async fn quiesce_cancellation_releases_acquired_lane_permits() {
        let gw = test_gateway();
        let worker_permit = gw.0.workers.clone().try_acquire_owned().unwrap();

        {
            let quiesce = gw.quiesce(Duration::from_secs(5));
            tokio::pin!(quiesce);
            assert!(futures_util::poll!(&mut quiesce).is_pending());
            // Request and transfer lanes were drained and held while waiting on workers.
            assert_eq!(gw.0.requests.available_permits(), 0);
            assert_eq!(gw.0.transfers.available_permits(), 0);
        }

        // Dropping the in-flight quiesce future must release every permit it acquired.
        assert_eq!(
            gw.0.requests.available_permits(),
            State::REQUEST_LANE_CAPACITY as usize
        );
        assert_eq!(
            gw.0.transfers.available_permits(),
            State::TRANSFER_LANE_CAPACITY as usize
        );
        assert_eq!(
            gw.0.workers.available_permits(),
            State::WORKER_LANE_CAPACITY as usize - 1
        );

        drop(worker_permit);
        gw.quiesce(Duration::from_secs(5)).await.unwrap();
        assert_eq!(
            gw.0.workers.available_permits(),
            State::WORKER_LANE_CAPACITY as usize
        );
    }

    #[tokio::test]
    async fn quiesce_times_out_when_lane_remains_occupied() {
        let gw = test_gateway();
        let transfer_permit = gw.0.transfers.clone().try_acquire_owned().unwrap();

        let err = gw.quiesce(Duration::from_millis(10)).await.unwrap_err();
        assert!(matches!(
            err,
            Error::ResourceExhausted(ref msg) if msg.contains("DAV work did not drain")
        ));
        assert_eq!(
            gw.0.requests.available_permits(),
            State::REQUEST_LANE_CAPACITY as usize
        );
        assert_eq!(
            gw.0.transfers.available_permits(),
            State::TRANSFER_LANE_CAPACITY as usize - 1
        );
        assert_eq!(
            gw.0.workers.available_permits(),
            State::WORKER_LANE_CAPACITY as usize
        );

        drop(transfer_permit);
        gw.quiesce(Duration::from_millis(50)).await.unwrap();
    }
}
