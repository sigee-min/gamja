use super::*;
use bytes::Buf;
use parking_lot::Mutex;
use std::io::{self, Read, SeekFrom};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
type Memory = Arc<Mutex<Option<Box<dyn Send>>>>;
enum Frame {
    Data(Bytes),
    Commit,
}
struct Input {
    rx: mpsc::Receiver<Frame>,
    current: Bytes,
    done: bool,
}
impl Read for Input {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(Frame::Data(bytes)) => self.current = bytes,
                Some(Frame::Commit) => {
                    self.done = true;
                    return Ok(0);
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "DAV upload was interrupted",
                    ));
                }
            }
        }
        let n = out.len().min(self.current.len());
        out[..n].copy_from_slice(&self.current[..n]);
        self.current.advance(n);
        Ok(n)
    }
}
pub(super) struct File {
    scope: Arc<Scope>,
    path: String,
    node: Node,
    offset: u64,
    reader: Option<Arc<dyn auth::user::storage::Reader>>,
    permit: Option<Arc<OwnedSemaphorePermit>>,
    memory: Memory,
    prefetch: Bytes,
    prefetch_offset: u64,
    sender: Option<mpsc::Sender<Frame>>,
    result: Option<oneshot::Receiver<Result<Node>>>,
    expected: Option<u64>,
    written: u64,
}
impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DavFile").field("path", &self.path).finish()
    }
}
impl Drop for File {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(reader) = self.reader.take() {
            let permit = self.permit.take();
            let memory = self.memory.clone();
            let binding = self.scope.binding().clone();
            // Tuple fields drop in declaration order: reader -> binding -> memory -> permit.
            let cleanup = (reader, binding, memory, permit);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || drop(cleanup));
            } else {
                drop(cleanup);
            }
        }
    }
}
const READ_PREFETCH_BYTES: usize = 512 * 1024;
const TRANSFER_RESERVE_BYTES: usize = READ_PREFETCH_BYTES + 8192;

pub(super) async fn open(fs: &Files, path: String, o: OpenOptions) -> FsResult<Box<dyn DavFile>> {
    let (previous, node) = validate_open_and_load_node(fs, &path, &o).await?;
    // LOCK can create an empty lock-null resource; no content stream follows it.
    if o.write && !fs.0.operation().is_put() {
        return open_lock_null(fs, path, previous, node).await;
    }
    let (permit, memory) = acquire_transfer_resources(fs)?;
    if o.write {
        open_write_stream(fs, path, &o, previous, node, permit, memory)
    } else {
        open_read_handle(fs, path, node, permit, memory).await
    }
}

async fn validate_open_and_load_node(
    fs: &Files,
    path: &str,
    o: &OpenOptions,
) -> FsResult<(Option<Node>, Node)> {
    if o.append || o.checksum.is_some() {
        return Err(FsError::NotImplemented);
    }
    fs.require(path, if o.write { "put" } else { "get" })?;
    let previous = match fs.node(path).await {
        Ok(n) => Some(n),
        Err(FsError::NotFound) => None,
        Err(e) => return Err(e),
    };
    if FileKind::of_opt(previous.as_ref()).is_some_and(|k| !k.is_file()) {
        return Err(FsError::Forbidden);
    }
    if o.create_new && previous.is_some() {
        return Err(FsError::Exists);
    }
    if !o.create && previous.is_none() {
        return Err(FsError::NotFound);
    }
    if o.size
        .is_some_and(|s| s > fs.0.state().config.max_file_bytes)
    {
        return Err(FsError::TooLarge);
    }
    let node = previous.clone().unwrap_or_else(|| Node {
        name: path.rsplit('/').next().unwrap_or("").into(),
        kind: FileKind::File.as_str().into(),
        size: 0,
        modified_unix_seconds: 0,
        mode: 0o644,
        uid: 0,
        gid: 0,
        version: String::new(),
    });
    Ok((previous, node))
}

async fn open_lock_null(
    fs: &Files,
    path: String,
    previous: Option<Node>,
    mut node: Node,
) -> FsResult<Box<dyn DavFile>> {
    if previous.is_none() {
        let f = fs.0.state().files.clone();
        let s = fs.0.share().to_owned();
        let p = path.clone();
        let held = fs.0.binding().clone();
        node =
            fs.0.state()
                .work(move || {
                    let _held = held;
                    f.upload_typed(&s, &p, &mut &b""[..], "application/octet-stream")
                })
                .await
                .map_err(|e| error(&fs.0, e))?;
        fs.0.publish_node(node.clone())
            .map_err(|_| FsError::GeneralFailure)?;
    }
    Ok(Box::new(File {
        scope: fs.0.clone(),
        path,
        node,
        offset: 0,
        reader: None,
        permit: None,
        memory: Arc::new(Mutex::new(None)),
        prefetch: Bytes::new(),
        prefetch_offset: 0,
        sender: None,
        result: None,
        expected: None,
        written: 0,
    }))
}

fn acquire_transfer_resources(fs: &Files) -> FsResult<(OwnedSemaphorePermit, Memory)> {
    let permit =
        fs.0.state()
            .transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| FsError::InsufficientStorage)?;
    let memory = Arc::new(Mutex::new(
        fs.0.state()
            .config
            .memory_reserve
            .as_ref()
            .map(|r| r(TRANSFER_RESERVE_BYTES))
            .transpose()
            .map_err(|e| error(&fs.0, e))?,
    ));
    Ok((permit, memory))
}

fn open_write_stream(
    fs: &Files,
    path: String,
    o: &OpenOptions,
    previous: Option<Node>,
    node: Node,
    permit: OwnedSemaphorePermit,
    memory: Memory,
) -> FsResult<Box<dyn DavFile>> {
    if !o.truncate && previous.is_some() {
        return Err(FsError::NotImplemented);
    }
    let (sender, rx) = mpsc::channel(2);
    let (tx, result) = oneshot::channel();
    let scope = fs.0.clone();
    let p = path.clone();
    let lease = memory.clone();
    let handle = tokio::runtime::Handle::try_current().map_err(|_| FsError::GeneralFailure)?;
    handle.spawn_blocking(move || {
        let _permit = permit;
        let _memory = lease;
        let mut input = Input {
            rx,
            current: Bytes::new(),
            done: false,
        };
        let content_type = scope.operation().content_type();
        let outcome = if let Some(old) = previous {
            scope
                .state()
                .files
                .replace(scope.share(), &p, &old.version, &mut input, content_type)
        } else {
            scope
                .state()
                .files
                .upload_typed(scope.share(), &p, &mut input, content_type)
        };
        let _ = tx.send(outcome);
    });
    Ok(Box::new(File {
        scope: fs.0.clone(),
        path,
        node,
        offset: 0,
        reader: None,
        permit: None,
        memory,
        prefetch: Bytes::new(),
        prefetch_offset: 0,
        sender: Some(sender),
        result: Some(result),
        expected: o.size,
        written: 0,
    }))
}

async fn open_read_handle(
    fs: &Files,
    path: String,
    node: Node,
    permit: OwnedSemaphorePermit,
    memory: Memory,
) -> FsResult<Box<dyn DavFile>> {
    let f = fs.0.state().files.clone();
    let share = fs.0.share().to_owned();
    let p = path.clone();
    let version = node.version.clone();
    let binding = fs.0.binding().clone();
    let reader =
        fs.0.state()
            .work(move || {
                let _binding = binding;
                f.open_read(&share, &p, &version)
            })
            .await
            .map_err(|e| error(&fs.0, e))?;
    Ok(Box::new(File {
        scope: fs.0.clone(),
        path,
        node,
        offset: 0,
        reader: Some(Arc::from(reader)),
        permit: Some(Arc::new(permit)),
        memory,
        prefetch: Bytes::new(),
        prefetch_offset: 0,
        sender: None,
        result: None,
        expected: None,
        written: 0,
    }))
}
impl File {
    async fn stopped(&mut self) -> FsError {
        self.sender.take();
        if let Some(result) = self.result.take()
            && let Ok(Err(error_value)) = result.await
        {
            return error(&self.scope, error_value);
        }
        FsError::GeneralFailure
    }
}
impl DavFile for File {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async move {
            Ok(
                Box::new(Metadata(self.node.clone(), self.scope.binding().id.clone()))
                    as Box<dyn DavMetaData>,
            )
        })
    }
    fn write_bytes(&mut self, bytes: Bytes) -> FsFuture<'_, ()> {
        Box::pin(async move {
            self.written = self
                .written
                .checked_add(bytes.len() as u64)
                .ok_or(FsError::TooLarge)?;
            if self.written > self.scope.state().config.max_file_bytes
                || self.expected.is_some_and(|n| self.written > n)
            {
                return Err(FsError::TooLarge);
            }
            let sender = self.sender.as_ref().ok_or(FsError::Forbidden)?.clone();
            let mut pos = 0usize;
            while pos < bytes.len() {
                let end = (pos + 64 * 1024).min(bytes.len());
                if sender
                    .send(Frame::Data(bytes.slice(pos..end)))
                    .await
                    .is_err()
                {
                    return Err(self.stopped().await);
                }
                pos = end;
            }
            Ok(())
        })
    }
    fn write_buf(&mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        Box::pin(async move {
            while buf.has_remaining() {
                let n = buf.remaining().min(64 * 1024);
                let bytes = buf.copy_to_bytes(n);
                self.write_bytes(bytes).await?;
            }
            Ok(())
        })
    }
    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        Box::pin(async move {
            let remaining = self.node.size.saturating_sub(self.offset) as usize;
            let count = count.min(READ_PREFETCH_BYTES).min(remaining);
            if count == 0 {
                return Ok(Bytes::new());
            }
            let buf_end = self
                .prefetch_offset
                .saturating_add(self.prefetch.len() as u64);
            if self.offset >= self.prefetch_offset && self.offset < buf_end {
                let rel = (self.offset - self.prefetch_offset) as usize;
                let take = count.min(self.prefetch.len() - rel);
                let out = self.prefetch.slice(rel..rel + take);
                self.offset += take as u64;
                return Ok(out);
            }
            let reader = self.reader.as_ref().ok_or(FsError::Forbidden)?.clone();
            let offset = self.offset;
            let fetch_len = count.max(READ_PREFETCH_BYTES).min(remaining);
            let binding = self.scope.binding().clone();
            let memory = self.memory.clone();
            let permit = self.permit.clone();
            let fetched = self
                .scope
                .state()
                .work(move || {
                    let _binding = binding;
                    let _memory = memory;
                    let _permit = permit;
                    let mut bytes = vec![0; fetch_len];
                    let n = reader.read_at(offset, &mut bytes)?;
                    bytes.truncate(n);
                    drop(reader);
                    Ok(Bytes::from(bytes))
                })
                .await
                .map_err(|e| error(&self.scope, e))?;
            let take = count.min(fetched.len());
            let out = fetched.slice(..take);
            self.prefetch_offset = offset;
            self.prefetch = fetched;
            self.offset += out.len() as u64;
            Ok(out)
        })
    }
    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        Box::pin(async move {
            if self.sender.is_some() {
                return Err(FsError::NotImplemented);
            }
            let next = match pos {
                SeekFrom::Start(n) => n as i128,
                SeekFrom::End(n) => self.node.size as i128 + n as i128,
                SeekFrom::Current(n) => self.offset as i128 + n as i128,
            };
            if next < 0 || next > u64::MAX as i128 {
                return Err(FsError::Forbidden);
            }
            self.offset = next as u64;
            Ok(self.offset)
        })
    }
    fn flush(&mut self) -> FsFuture<'_, ()> {
        Box::pin(async move {
            let Some(sender) = self.sender.take() else {
                return Ok(());
            };
            if !self.scope.is_body_complete() || self.expected.is_some_and(|n| n != self.written) {
                return Err(FsError::GeneralFailure);
            }
            if sender.send(Frame::Commit).await.is_err() {
                return Err(self.stopped().await);
            }
            let node = self
                .result
                .take()
                .ok_or(FsError::GeneralFailure)?
                .await
                .map_err(|_| FsError::GeneralFailure)?
                .map_err(|e| error(&self.scope, e))?;
            self.node = node.clone();
            self.scope
                .publish_node(node)
                .map_err(|_| FsError::GeneralFailure)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{Destination, WebdavOperation, test_scope_with_op};
    use auth::user::storage::{
        Collection, CollectionStorage, Directory, MoveOutcome, Reader, Share,
    };
    use contracts::{table::PlatformTableClient, test_support::MemTable};
    use std::{
        collections::HashSet,
        io::Write,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        thread::ThreadId,
    };

    struct TrackingReader {
        data: Vec<u8>,
        drop_threads: Arc<Mutex<HashSet<ThreadId>>>,
        drops: Arc<AtomicUsize>,
        drop_events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Reader for TrackingReader {
        fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize> {
            let start = (offset as usize).min(self.data.len());
            let n = out.len().min(self.data.len() - start);
            out[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }
    }
    impl Drop for TrackingReader {
        fn drop(&mut self) {
            self.drop_threads.lock().insert(std::thread::current().id());
            self.drop_events.lock().push("reader");
            self.drops.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct MockStorage {
        worker_threads: Arc<Mutex<HashSet<ThreadId>>>,
        drop_threads: Arc<Mutex<HashSet<ThreadId>>>,
        drops: Arc<AtomicUsize>,
        drop_events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl MockStorage {
        fn new() -> Self {
            Self {
                worker_threads: Arc::new(Mutex::new(HashSet::new())),
                drop_threads: Arc::new(Mutex::new(HashSet::new())),
                drops: Arc::new(AtomicUsize::new(0)),
                drop_events: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn record_thread(&self) {
            self.worker_threads
                .lock()
                .insert(std::thread::current().id());
        }
        fn file_node(name: &str, size: u64) -> Node {
            Node {
                name: name.into(),
                kind: "file".into(),
                size,
                modified_unix_seconds: 1,
                mode: 0o644,
                uid: 0,
                gid: 0,
                version: "v1".into(),
            }
        }
    }
    impl CollectionStorage for MockStorage {
        fn tree_epoch(&self, _: &str) -> Result<u64> {
            Ok(1)
        }
        fn copy_collection(&self, edit: Collection<'_>, _: &AtomicBool) -> Result<Node> {
            self.record_thread();
            Ok(Node {
                name: edit.target.into(),
                kind: "directory".into(),
                size: 0,
                modified_unix_seconds: 1,
                mode: 0o755,
                uid: 0,
                gid: 0,
                version: "v2".into(),
            })
        }
        fn move_collection(&self, _: Collection<'_>, _: &AtomicBool) -> Result<MoveOutcome> {
            self.record_thread();
            Ok(MoveOutcome {
                source_removed: true,
            })
        }
    }
    impl Storage for MockStorage {
        fn as_collection(&self) -> Option<&dyn CollectionStorage> {
            Some(self)
        }
        fn share(&self, id: &str) -> Result<Arc<Share>> {
            if id != "test" {
                return Err(Error::NotFound);
            }
            Ok(Arc::new(Share {
                id: "test".into(),
                name: "test".into(),
                host: "127.0.0.1".into(),
                port: 2049,
                read_only: false,
                export_path: "/".into(),
            }))
        }
        fn shares(&self) -> Result<Vec<Share>> {
            Ok(vec![self.share("test")?.as_ref().clone()])
        }
        fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
            Ok(Directory {
                version: "v1".into(),
                entries: Vec::new(),
                next_cursor: None,
            })
        }
        fn stat(&self, _: &str, path: &str) -> Result<Node> {
            self.record_thread();
            if path.starts_with("new-") {
                return Err(Error::NotFound);
            }
            Ok(Self::file_node(path, 11))
        }
        fn download(&self, _: &str, _: &str, _: &str, out: &mut dyn Write) -> Result<()> {
            out.write_all(b"hello-world")?;
            Ok(())
        }
        fn open_read(&self, _: &str, _: &str, _: &str) -> Result<Box<dyn Reader>> {
            self.record_thread();
            Ok(Box::new(TrackingReader {
                data: b"hello-world".to_vec(),
                drop_threads: self.drop_threads.clone(),
                drops: self.drops.clone(),
                drop_events: self.drop_events.clone(),
            }))
        }
        fn upload(&self, _: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
            self.record_thread();
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            Ok(Self::file_node(path, buf.len() as u64))
        }
        fn replace(
            &self,
            _: &str,
            path: &str,
            _: &str,
            input: &mut dyn Read,
            _: &str,
        ) -> Result<Node> {
            self.upload("test", path, input)
        }
        fn mkdir(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        fn copy(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            to: &str,
            _: &AtomicBool,
        ) -> Result<Node> {
            self.record_thread();
            Ok(Self::file_node(to, 11))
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
            self.record_thread();
            Ok(MoveOutcome {
                source_removed: true,
            })
        }
    }

    fn test_state(storage: Arc<MockStorage>) -> Arc<crate::State> {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        Gateway::new(storage, tables, Config::default()).unwrap().0
    }

    #[test]
    fn file_drop_uses_bounded_blocking_pool_and_inline_fallback_outside_runtime() {
        let storage = Arc::new(MockStorage::new());
        let state = test_state(storage.clone());

        // 1. Inside Tokio runtime (max_blocking_threads = 2): 24 open/read/drop cycles stay bounded.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()
            .unwrap();
        rt.block_on(async {
            for _ in 0..24 {
                let scope = test_scope_with_op(
                    state.clone(),
                    "alice",
                    "doc.txt".into(),
                    None,
                    WebdavOperation::Read,
                );
                let fs = Files::new(scope);
                let mut f = open(
                    &fs,
                    "doc.txt".into(),
                    OpenOptions {
                        read: true,
                        ..OpenOptions::default()
                    },
                )
                .await
                .unwrap();
                let chunk = f.read_bytes(11).await.unwrap();
                assert_eq!(chunk.as_ref(), b"hello-world");
                drop(f);
                // Wait for async spawn_blocking drop to release the transfer permit.
                tokio::time::timeout(Duration::from_secs(2), async {
                    while state.transfers.available_permits() < 2 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
        });
        assert_eq!(storage.drops.load(Ordering::Acquire), 24);
        assert!(
            storage.drop_threads.lock().len() <= 2,
            "file drops must stay within Tokio's 2-thread bounded blocking pool"
        );
        drop(rt);

        // 2. Outside Tokio runtime: synchronous inline fallback drops reader -> memory -> permit in order.
        storage.drop_events.lock().clear();
        struct OrderGuard(Arc<Mutex<Vec<&'static str>>>);
        impl Drop for OrderGuard {
            fn drop(&mut self) {
                self.0.lock().push("memory");
            }
        }
        let scope = test_scope_with_op(
            state.clone(),
            "alice",
            "doc.txt".into(),
            None,
            WebdavOperation::Read,
        );
        let permit = state.transfers.clone().try_acquire_owned().unwrap();
        assert_eq!(state.transfers.available_permits(), 1);
        let file = File {
            scope,
            path: "doc.txt".into(),
            node: MockStorage::file_node("doc.txt", 11),
            offset: 0,
            reader: Some(Arc::new(TrackingReader {
                data: b"hello-world".to_vec(),
                drop_threads: storage.drop_threads.clone(),
                drops: storage.drops.clone(),
                drop_events: storage.drop_events.clone(),
            })),
            permit: Some(Arc::new(permit)),
            memory: Arc::new(Mutex::new(Some(Box::new(OrderGuard(
                storage.drop_events.clone(),
            ))))),
            prefetch: Bytes::new(),
            prefetch_offset: 0,
            sender: None,
            result: None,
            expected: None,
            written: 0,
        };
        drop(file);
        assert_eq!(storage.drops.load(Ordering::Acquire), 25);
        assert_eq!(state.transfers.available_permits(), 2);
        assert_eq!(*storage.drop_events.lock(), vec!["reader", "memory"]);
    }

    #[test]
    fn upload_collection_copy_and_relocate_use_bounded_blocking_pool() {
        let storage = Arc::new(MockStorage::new());
        let state = test_state(storage.clone());
        // On a current-thread runtime only blocking workers start new threads.
        let pool_threads = Arc::new(Mutex::new(HashSet::new()));
        let workers = pool_threads.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .on_thread_start(move || {
                workers.lock().insert(std::thread::current().id());
            })
            .build()
            .unwrap();
        rt.block_on(async {
            // Upload stream via spawn_blocking.
            for i in 0..8 {
                let scope = test_scope_with_op(
                    state.clone(),
                    "alice",
                    format!("new-{i}.txt"),
                    None,
                    WebdavOperation::Put {
                        content_type: "text/plain".into(),
                    },
                );
                let fs = Files::new(scope);
                let opts = OpenOptions {
                    write: true,
                    create: true,
                    size: Some(5),
                    ..OpenOptions::default()
                };
                let mut f = open(&fs, format!("new-{i}.txt"), opts).await.unwrap();
                f.write_bytes(Bytes::from_static(b"hello")).await.unwrap();
                f.flush().await.unwrap();
                // The upload sends its result before its blocking closure drops the permit.
                // Wait for cleanup before the next nonblocking transfer admission.
                let _all_permits = state
                    .transfers
                    .acquire_many(crate::State::TRANSFER_LANE_CAPACITY)
                    .await
                    .unwrap();
            }

            // Collection copy via spawn_blocking.
            for i in 0..8 {
                let src_dir = Node {
                    name: "src".into(),
                    kind: "directory".into(),
                    size: 0,
                    modified_unix_seconds: 1,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    version: "v1".into(),
                };
                let dst = format!("dst-{i}");
                let scope = test_scope_with_op(
                    state.clone(),
                    "alice",
                    "src".into(),
                    Some(src_dir),
                    WebdavOperation::Copy {
                        destination: Destination {
                            path: dst.clone(),
                            existing: None,
                        },
                        collection_epoch: Some(1),
                        recursive: true,
                    },
                );
                Files::new(scope).copy_collection(dst).await.unwrap();
            }

            // File relocate (copy & move) via spawn_blocking.
            for i in 0..8 {
                let scope = test_scope_with_op(
                    state.clone(),
                    "alice",
                    "doc.txt".into(),
                    None,
                    WebdavOperation::Copy {
                        destination: Destination {
                            path: format!("copy-{i}.txt"),
                            existing: None,
                        },
                        collection_epoch: None,
                        recursive: false,
                    },
                );
                let fs = Files::new(scope);
                let from = DavPath::new("/doc.txt").unwrap();
                let to = DavPath::new(&format!("/copy-{i}.txt")).unwrap();
                DavFileSystem::copy(&fs, &from, &to).await.unwrap();
            }
        });
        assert_eq!(state.transfers.available_permits(), 2);
        let observed = storage.worker_threads.lock();
        assert!(!observed.is_empty());
        assert!(observed.is_subset(&pool_threads.lock()));
        assert!(
            observed.len() <= 2,
            "all webdav blocking transfers must reuse Tokio's 2-thread bounded pool"
        );
    }
}
