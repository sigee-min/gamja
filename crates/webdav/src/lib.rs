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
const STRIPE_COUNT: usize = 64;

pub(crate) fn stripe_index(scope: &str, path: &str) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    scope.hash(&mut h);
    path.hash(&mut h);
    (h.finish() as usize) & (STRIPE_COUNT - 1)
}

pub(crate) fn apply_security_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    headers.insert("cache-control", http::HeaderValue::from_static("no-store"));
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
        let make_stripes = || {
            (0..STRIPE_COUNT)
                .map(|_| Arc::new(tokio::sync::Mutex::new(())))
                .collect()
        };
        Ok(Self(Arc::new(State {
            files,
            tables,
            config,
            requests: Arc::new(Semaphore::new(State::REQUEST_LANE_CAPACITY as usize)),
            workers: Arc::new(Semaphore::new(State::WORKER_LANE_CAPACITY as usize)),
            transfers: Arc::new(Semaphore::new(State::TRANSFER_LANE_CAPACITY as usize)),
            closing: AtomicBool::new(false),
            lock_stripes: make_stripes(),
            operations: Arc::new(tokio::sync::RwLock::new(())),
            paths: make_stripes(),
        })))
    }
}
impl State {
    const REQUEST_LANE_CAPACITY: u32 = Gateway::REQUEST_CAPACITY as u32;
    const WORKER_LANE_CAPACITY: u32 = 2;
    const TRANSFER_LANE_CAPACITY: u32 = 2;

    fn lock_stripe(&self, scope_key: &str, path: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.lock_stripes[stripe_index(scope_key, path)])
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
    apply_security_headers(r.headers_mut());
    r
}
