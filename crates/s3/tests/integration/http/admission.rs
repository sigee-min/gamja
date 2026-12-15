#![allow(clippy::disallowed_types)]
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn put_prefix(
    srv: &Running,
    k: &str,
    full: &[u8],
    n: usize,
    conn: &str,
) -> tokio::net::TcpStream {
    let raw = format!("Content-Length: {}\r\nConnection: {conn}\r\n", full.len());
    let mut sock = srv
        .write_head("PUT", &format!("/test-bucket/{k}"), full, &[], &raw)
        .await;
    sock.write_all(&full[..n]).await.unwrap();
    sock
}

fn spools(path: &Path) -> Vec<std::fs::Metadata> {
    let tmp = path.join("temporary");
    if !tmp.exists() {
        return Vec::new();
    }
    std::fs::read_dir(tmp)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap())
        .filter(|m| m.is_file())
        .collect()
}

fn reserve_tracker() -> (Arc<AtomicU64>, Arc<streaming::MemoryReserve>) {
    struct Lease(Arc<AtomicU64>, u64);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::Relaxed);
        }
    }
    let used = Arc::new(AtomicU64::new(0));
    let u = used.clone();
    let reserve = Arc::new(move |bytes: usize| {
        u.fetch_add(bytes as u64, Ordering::Relaxed);
        Ok(Box::new(Lease(u.clone(), bytes as u64)) as Box<dyn Send>)
    });
    (used, reserve)
}

struct PausedCleanup {
    inner: MemTable,
    tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    rx: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl contracts::test_support::TestTablePort for PausedCleanup {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.inner)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if let Some(tx) = self.tx.lock().unwrap().take() {
            let _ = tx.send(());
            self.rx.lock().unwrap().recv().unwrap();
        }
        self.inner.query(req)
    }
}
contracts::test_support::impl_table_port!(PausedCleanup);

impl PartitionDirectoryPort for PausedCleanup {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(table_id)
    }
}

impl PlatformTableEnsurePort for PausedCleanup {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_admission_queues_timeouts_paused_cleanup_and_keepalive_rotation() {
    // 1. Queued body waits without staging until active client drops (0 temp files).
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let (reserved, reserve) = reserve_tracker();
    let srv = Running::start_cfg(store.clone(), dir.path(), |c| {
        (c.limits.request_timeout, c.limits.max_active_requests) = (Duration::from_secs(2), 1);
        c.admission.memory_reserve = Some(reserve);
    })
    .await;
    let first = put_prefix(&srv, "active", b"ab", 1, "close").await;
    wait_for(Duration::from_secs(1), || {
        reserved.load(Ordering::Relaxed) == 2
    })
    .await;
    let mut queued = put_prefix(&srv, "queued", b"cd", 2, "close").await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(reserved.load(Ordering::Relaxed), 2);
    assert!(spools(dir.path()).is_empty());
    let r = tokio::time::timeout(Duration::from_millis(20), queued.read(&mut [0; 1])).await;
    assert!(r.is_err());
    drop(first);
    let mut resp = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(1), queued.read_to_end(&mut resp)).await;
    r.unwrap().unwrap();
    assert!(resp.starts_with(b"HTTP/1.1 200"));
    assert!(store.head_object(DatasetId(1), "active").is_err());
    assert!(store.head_object(DatasetId(1), "queued").is_ok());
    srv.stop().await;

    // 2. Admission timeout releases permit; started PUT finishes once after HTTP timeout.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let (reserved, reserve) = reserve_tracker();
    let srv = Running::start_cfg(store.clone(), dir.path(), |c| {
        (c.limits.request_timeout, c.limits.max_active_requests) = (Duration::from_millis(100), 1);
        c.admission.memory_reserve = Some(reserve);
    })
    .await;
    let active = put_prefix(&srv, "slow", b"ab", 1, "close").await;
    wait_for(Duration::from_secs(1), || {
        reserved.load(Ordering::Relaxed) == 2
    })
    .await;
    assert!(spools(dir.path()).is_empty());
    drop(put_prefix(&srv, "abandoned", b"cd", 2, "close").await);
    tokio::time::sleep(Duration::from_millis(160)).await;
    drop(active);
    assert_eq!(srv.put("/test-bucket/after-timeout", b"fresh").await, 200);

    let gate = Arc::new(PutGate::default());
    *store.put_gate.lock().unwrap() = Some(gate.clone());
    let mut sock = put_prefix(&srv, "late", b"once", 4, "close").await;
    wait_for(Duration::from_secs(1), || {
        gate.started.load(Ordering::Acquire)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), sock.read_to_end(&mut Vec::new())).await;
    assert!(store.head_object(DatasetId(1), "late").is_err());
    *gate.released.lock().unwrap() = true;
    gate.changed.notify_all();
    srv.gateway.quiesce(Duration::from_secs(1)).await.unwrap();
    assert!(store.head_object(DatasetId(1), "late").is_ok());
    assert!(gate.calls.load(Ordering::Relaxed) == 1 && store.history.lock().unwrap().len() == 2);
    srv.stop().await;

    // 3. Paused background multipart cleanup never stalls foreground requests.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let st = PersistentState {
        tables: PlatformTableClient::from_unified(Arc::new(PausedCleanup {
            inner: MemTable::new(),
            tx: Mutex::new(Some(started)),
            rx: Mutex::new(blocked),
        })),
        parts: store.clone(),
    };
    let srv = Running::start_cfg(store, dir.path(), |c| c.multipart.persistent_state = st).await;
    tokio::time::timeout(Duration::from_secs(2), ready)
        .await
        .unwrap()
        .unwrap();
    let f = srv.req("HEAD", "/test-bucket/missing");
    let resp = tokio::time::timeout(Duration::from_secs(1), f).await;
    release.send(()).unwrap();
    assert_eq!(resp.expect("expiry stalled foreground").status, 404);
    srv.stop().await;

    // 4. Pressure rotation closes after first PUT without aborting body and serves second client.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let (reserved, reserve) = reserve_tracker();
    let srv = Running::start_cfg(store.clone(), dir.path(), |c| {
        c.limits.request_timeout = Duration::from_secs(3);
        (c.limits.max_active_requests, c.limits.max_connections) = (1, 1);
        c.admission.memory_reserve = Some(reserve);
    })
    .await;
    let mut first = put_prefix(&srv, "active-first", b"abcdef", 3, "keep-alive").await;
    wait_for(Duration::from_secs(1), || {
        reserved.load(Ordering::Relaxed) == 6
    })
    .await;
    assert!(spools(dir.path()).is_empty());
    let mut second = put_prefix(&srv, "next-client", b"gh", 2, "close").await;
    let r = tokio::time::timeout(Duration::from_millis(30), first.read(&mut [0; 1])).await;
    assert!(r.is_err());
    first.write_all(b"def").await.unwrap();
    let (mut r1, mut r2) = (Vec::new(), Vec::new());
    tokio::time::timeout(Duration::from_secs(1), first.read_to_end(&mut r1))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), second.read_to_end(&mut r2))
        .await
        .unwrap()
        .unwrap();
    let h1 = String::from_utf8_lossy(&r1).to_ascii_lowercase();
    assert!(r1.starts_with(b"HTTP/1.1 200") && h1.contains("connection: close"));
    assert!(r2.starts_with(b"HTTP/1.1 200") && store.history.lock().unwrap().len() == 2);
    assert_eq!(
        store.objects.lock().unwrap()[&(1, "active-first".into())].1,
        b"abcdef"
    );
    srv.stop().await;
}
