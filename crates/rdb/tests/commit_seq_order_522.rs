//! Regression & concurrency tests for GitHub issue #522:
//! Preserve monotonic commit sequence order, history pre-image chaining, and `AS OF SYSTEM TIME`
//! accuracy across concurrent writes, COW branches, and store reopen on a `K = 4` cluster.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    rdb::{RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    storage::KvDurabilityPort,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::{Condvar, Mutex};
use rdb::{
    RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database,
    storage::branch_io::{
        BranchCommitRequest, LogicalMutation, StoreCommitLock, commit_branch_mutations_locked,
        read_persisted_commit_seq, store_commit_lock,
    },
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

const SHARD_COUNT: usize = 4;

struct LocalEnsure(Arc<TableEngine>);

impl PlatformTableEnsurePort for LocalEnsure {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let mut next_id = self
            .0
            .list_tables()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0)
            + 1;
        let mut tables = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            let name = TableName::parse(&spec.name)?;
            match self.0.get_table_schema_by_name(&name) {
                Ok(existing) => tables.push(EnsuredPlatformTable {
                    table_id: existing.id,
                    name: existing.name.clone(),
                    service: spec.service,
                    created: false,
                }),
                Err(Error::NotFound) => {
                    let id = TableId(next_id);
                    next_id += 1;
                    let schema = spec.to_table_schema(id, 1)?;
                    self.0.create_table(&schema)?;
                    tables.push(EnsuredPlatformTable {
                        table_id: id,
                        name: schema.name,
                        service: spec.service,
                        created: true,
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

#[derive(Default)]
struct InMemSlab {
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    next_off: Mutex<u32>,
}

impl SlabPort for InMemSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut off = self.next_off.lock();
        let cur = *off;
        *off = cur.saturating_add(raw.len() as u32 + 64);
        self.live
            .lock()
            .insert(cur, (Bytes::copy_from_slice(raw), 1));
        Ok(ExtentPtr {
            content_id: ContentId::from_bytes(raw),
            slab_id: SlabId(1),
            byte_offset: cur,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        Ok(Vec::new())
    }

    fn put_aligned(&self, raw: &[u8], _frame: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        if let Some((_, rc)) = self.live.lock().get_mut(&ptr.byte_offset) {
            *rc += 1;
            return Ok(*ptr);
        }
        Err(Error::NotFound)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.live
            .lock()
            .get(&ptr.byte_offset)
            .map(|(b, _)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut live = self.live.lock();
        if let Some((_, rc)) = live.get_mut(&ptr.byte_offset) {
            *rc = rc.saturating_sub(1);
            if *rc == 0 {
                live.remove(&ptr.byte_offset);
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

/// Deterministic bounded handshake coordinating two concurrent commits on the same store.
///
/// 1. Worker 1 pauses in `before_write(first_scope)` and signals `first_paused`.
/// 2. Worker 2 waits for `first_paused` and invokes `commit_tx`.
/// 3. Worker 1 waits until EITHER:
///    - `store_lock.contended_waiters() > baseline_waiters` (positive proof that Worker 2
///      actually attempted entry at the per-store serialization boundary while Worker 1 held it),
///    - OR `competing_overtook` is set by `after_commit(second_scope)` (meaning serialization was
///      bypassed and Worker 2 published first, waking Worker 1 immediately for reverse publication).
/// 4. If neither is observed before the bounded deadline, `pause_first_in_before_write` fails with
///    `Error::Conflict` so a descheduled worker or bypassed boundary can never silently pass.
struct CompetingCommitHandshake {
    first_scope: u64,
    second_scope: u64,
    store_lock: StoreCommitLock,
    baseline_waiters: u64,
    state: Mutex<HandshakeState>,
    cv: Condvar,
}

#[derive(Default)]
struct HandshakeState {
    first_paused: bool,
    first_resumed: bool,
    contention_observed: bool,
    competing_overtook: bool,
}

impl CompetingCommitHandshake {
    fn new(first_scope: u64, second_scope: u64, store_lock: StoreCommitLock) -> Self {
        let baseline_waiters = store_lock.contended_waiters();
        Self {
            first_scope,
            second_scope,
            store_lock,
            baseline_waiters,
            state: Mutex::new(HandshakeState::default()),
            cv: Condvar::new(),
        }
    }

    fn wait_for_first_paused(&self) {
        let mut st = self.state.lock();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !st.first_paused {
            assert!(
                !self.cv.wait_until(&mut st, deadline).timed_out(),
                "timed out waiting for first commit (scope {}) to pause in before_write",
                self.first_scope,
            );
        }
    }

    fn pause_first_in_before_write(&self) -> Result<()> {
        let mut st = self.state.lock();
        st.first_paused = true;
        self.cv.notify_all();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if st.competing_overtook {
                st.first_resumed = true;
                return Ok(());
            }
            if self.store_lock.contended_waiters() > self.baseline_waiters {
                st.contention_observed = true;
                st.first_resumed = true;
                return Ok(());
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                st.first_resumed = true;
                return Err(Error::conflict(
                    "timed out without observing competing commit contention at StoreCommitLock",
                ));
            }
            let step = (now + Duration::from_millis(1)).min(deadline);
            let _ = self.cv.wait_until(&mut st, step);
        }
    }

    fn note_second_published(&self) {
        let mut st = self.state.lock();
        if st.first_paused && !st.first_resumed {
            st.competing_overtook = true;
            self.cv.notify_all();
        }
    }

    fn contention_observed(&self) -> bool {
        self.state.lock().contention_observed
    }

    fn competing_overtook(&self) -> bool {
        self.state.lock().competing_overtook
    }
}

/// Bounded 2-party rendezvous that fails promptly with a clear error instead of hanging
/// if a global lock regression prevents two independent shards from publishing concurrently.
struct TimedRendezvous {
    timeout: Duration,
    state: Mutex<RendezvousState>,
    cv: Condvar,
}

#[derive(Default)]
struct RendezvousState {
    arrived: usize,
    timed_out: bool,
}

impl TimedRendezvous {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            state: Mutex::new(RendezvousState::default()),
            cv: Condvar::new(),
        }
    }

    fn arrive(&self) -> Result<()> {
        let mut st = self.state.lock();
        st.arrived += 1;
        if st.arrived >= 2 {
            self.cv.notify_all();
            return Ok(());
        }
        let deadline = std::time::Instant::now() + self.timeout;
        while st.arrived < 2 && !st.timed_out {
            if self.cv.wait_until(&mut st, deadline).timed_out() {
                st.timed_out = true;
                self.cv.notify_all();
                return Err(Error::conflict(format!(
                    "cross-shard commits failed to reach before_write concurrently within {:?} (global lock regression)",
                    self.timeout
                )));
            }
        }
        if st.arrived >= 2 {
            Ok(())
        } else {
            Err(Error::conflict(
                "cross-shard rendezvous aborted after peer timed out",
            ))
        }
    }
}

/// Configurable `KvDurabilityPort` used to inject deterministic handshakes into `before_write`
/// and assert mutual exclusion + publication order per shard store.
struct BarrierDurabilityPort {
    reject_after: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    published_scopes: Mutex<Vec<u64>>,
    handshake: Mutex<Option<Arc<CompetingCommitHandshake>>>,
    parallel_rendezvous: Mutex<Option<Arc<TimedRendezvous>>>,
}

impl BarrierDurabilityPort {
    fn new() -> Self {
        Self {
            reject_after: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            published_scopes: Mutex::new(Vec::new()),
            handshake: Mutex::new(None),
            parallel_rendezvous: Mutex::new(None),
        }
    }

    fn arm_handshake(&self, handshake: Arc<CompetingCommitHandshake>) {
        *self.handshake.lock() = Some(handshake);
    }

    fn arm_parallel_rendezvous(&self, rendezvous: Arc<TimedRendezvous>) {
        *self.parallel_rendezvous.lock() = Some(rendezvous);
    }

    fn reset_metrics(&self) {
        self.max_in_flight.store(0, Ordering::SeqCst);
        self.published_scopes.lock().clear();
        *self.handshake.lock() = None;
    }

    fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }

    fn published_scopes(&self) -> Vec<u64> {
        self.published_scopes.lock().clone()
    }
}

impl KvDurabilityPort for BarrierDurabilityPort {
    fn before_write(&self, scope_id: u64) -> Result<()> {
        if self
            .reject_after
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            == Ok(1)
        {
            return Err(Error::conflict("injected durability failure"));
        }
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(cur, Ordering::SeqCst);

        let maybe_hs = self
            .handshake
            .lock()
            .as_ref()
            .filter(|hs| hs.first_scope == scope_id)
            .cloned();
        if let Some(hs) = maybe_hs {
            hs.pause_first_in_before_write()?;
        }

        let maybe_rendezvous = self.parallel_rendezvous.lock().take();
        if let Some(rendezvous) = maybe_rendezvous
            && let Err(err) = rendezvous.arrive()
        {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return Err(err);
        }
        Ok(())
    }

    fn after_commit(&self, scope_id: u64, _new_generation: u64) -> Result<()> {
        self.published_scopes.lock().push(scope_id);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        let maybe_hs = self
            .handshake
            .lock()
            .as_ref()
            .filter(|hs| hs.second_scope == scope_id)
            .cloned();
        if let Some(hs) = maybe_hs {
            hs.note_second_published();
        }
        Ok(())
    }
}

struct K4BarrierRouter {
    clock: Arc<LogicalClock>,
    stores: Vec<Arc<Store>>,
    durabilities: Vec<Arc<BarrierDurabilityPort>>,
}

impl K4BarrierRouter {
    fn shard_index(shard_key: &[u8], shard_count: usize) -> usize {
        let hash = blake3::hash(shard_key);
        (hash.as_bytes()[0] as usize) % shard_count
    }

    fn durability_for(&self, store: &Store) -> Arc<BarrierDurabilityPort> {
        let idx = self
            .stores
            .iter()
            .position(|s| s.id() == store.id())
            .expect("store must belong to router");
        Arc::clone(&self.durabilities[idx])
    }
}

impl RdbStoreRouter for K4BarrierRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let idx = Self::shard_index(shard_key, self.stores.len());
        Ok(Arc::clone(&self.stores[idx]))
    }

    fn durability_for_store(&self, store: &Store) -> Result<Arc<dyn KvDurabilityPort>> {
        Ok(self.durability_for(store) as Arc<dyn KvDurabilityPort>)
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

struct LogicalClock(AtomicUsize);
impl model::time::Clock for LogicalClock {
    fn now_ms(&self) -> u64 {
        2_000_000_000_000 + self.0.fetch_add(1, Ordering::SeqCst) as u64
    }
}

struct TestCluster {
    dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    stores: Vec<Arc<Store>>,
    _cat_store: Arc<Store>,
    router: Arc<K4BarrierRouter>,
    slab: Arc<InMemSlab>,
    cat_slab: Arc<InMemSlab>,
    engine: Arc<RdbEngine>,
}

impl TestCluster {
    fn new() -> Self {
        Self::with_config(RdbConfig::default())
    }

    fn with_config(config: RdbConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shard_paths: Vec<PathBuf> = (0..SHARD_COUNT)
            .map(|i| dir.path().join(format!("shard-{i}.img")))
            .collect();
        let cat_path = dir.path().join("catalog.img");
        let slab = Arc::new(InMemSlab::default());
        let cat_slab = Arc::new(InMemSlab::default());
        let (stores, cat_store, router, engine) =
            Self::open_inner(&shard_paths, &cat_path, true, &slab, &cat_slab, config);
        Self {
            dir,
            shard_paths,
            cat_path,
            stores,
            _cat_store: cat_store,
            router,
            slab,
            cat_slab,
            engine,
        }
    }

    fn open_inner(
        shard_paths: &[PathBuf],
        cat_path: &Path,
        create: bool,
        slab: &Arc<InMemSlab>,
        cat_slab: &Arc<InMemSlab>,
        config: RdbConfig,
    ) -> (
        Vec<Arc<Store>>,
        Arc<Store>,
        Arc<K4BarrierRouter>,
        Arc<RdbEngine>,
    ) {
        let mut stores = Vec::with_capacity(shard_paths.len());
        let mut durabilities = Vec::with_capacity(shard_paths.len());
        for path in shard_paths {
            let group = if create {
                Group::create_image(path, 16 << 20).unwrap()
            } else {
                Group::open(std::slice::from_ref(path)).unwrap()
            };
            stores.push(Arc::new(Store::new(group, Limits::default()).unwrap()));
            durabilities.push(Arc::new(BarrierDurabilityPort::new()));
        }
        let cat_group = if create {
            Group::create_image(cat_path, 16 << 20).unwrap()
        } else {
            Group::open(&[cat_path.to_path_buf()]).unwrap()
        };
        let cat_store = Arc::new(Store::new(cat_group, Limits::default()).unwrap());
        let tbl_engine = Arc::new(TableEngine::new(
            Arc::clone(&cat_store),
            Arc::clone(cat_slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let router = Arc::new(K4BarrierRouter {
            clock: Arc::new(LogicalClock(AtomicUsize::new(0))),
            stores: stores.clone(),
            durabilities,
        });
        let engine = RdbEngine::open_with_clock(
            Arc::clone(&router) as Arc<dyn RdbStoreRouter>,
            Arc::clone(slab) as Arc<dyn SlabPort>,
            platform,
            None,
            config,
            router.clock.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        (stores, cat_store, router, engine)
    }

    fn restart(self) -> Self {
        let Self {
            dir,
            shard_paths,
            cat_path,
            stores,
            _cat_store,
            router,
            slab,
            cat_slab,
            engine,
        } = self;
        drop(engine);
        drop(router);
        drop(stores);
        drop(_cat_store);
        let (stores, cat_store, router, engine) = Self::open_inner(
            &shard_paths,
            &cat_path,
            false,
            &slab,
            &cat_slab,
            RdbConfig::default(),
        );
        Self {
            dir,
            shard_paths,
            cat_path,
            stores,
            _cat_store: cat_store,
            router,
            slab,
            cat_slab,
            engine,
        }
    }

    fn store_for_db(&self, db_name: &str) -> Arc<Store> {
        let db = self
            .engine
            .catalog()
            .require_database("default", db_name)
            .unwrap();
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let key = shard_key_for_database(root_db_id);
        self.router.store_for_shard(&key).unwrap()
    }
}

fn sess(db: &str) -> RdbSessionContext {
    RdbSessionContext {
        cluster: "default".into(),
        database: db.into(),
        schema: "public".into(),
        user: "postgres".into(),
        isolation: RdbIsolationLevel::ReadCommitted,
        ..RdbSessionContext::default()
    }
}

async fn query_single_text(engine: &RdbEngine, session: &RdbSessionContext, sql: &str) -> String {
    let res = engine.execute_statement(session, sql, &[]).await.unwrap();
    assert_eq!(res.rows.len(), 1, "expected 1 row for `{sql}`");
    match &res.rows[0].values[0] {
        RdbValue::Text(s) => s.clone(),
        other => panic!("expected Text value for `{sql}`, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_commits_preserve_monotonic_seq_history_and_as_of_after_reopen() {
    let cluster = TestCluster::new();
    let s = sess("postgres");

    cluster
        .engine
        .execute_statement(&s, "CREATE TABLE items (id INT PRIMARY KEY, val TEXT)", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&s, "INSERT INTO items VALUES (1, 'v1')", &[])
        .await
        .unwrap();

    let gen1 = cluster.engine.pin_time_travel("pin_gen1").unwrap();
    let shard_store = cluster.store_for_db("postgres");
    let durability = cluster.router.durability_for(&shard_store);
    durability.reset_metrics();

    // Start two concurrent ReadCommitted transactions from the same persisted generation `gen1`.
    let tx1 = cluster
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;
    let tx2 = cluster
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;

    let mut s1 = s.clone();
    s1.tx_id = Some(tx1);
    let mut s2 = s.clone();
    s2.tx_id = Some(tx2);

    cluster
        .engine
        .execute_statement(&s1, "UPDATE items SET val = 'v2' WHERE id = 1", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&s2, "UPDATE items SET val = 'v3' WHERE id = 1", &[])
        .await
        .unwrap();

    // Pause tx1 inside `before_write` while tx2 attempts to commit concurrently and contends at
    // the per-store commit serialization boundary.
    let handshake = Arc::new(CompetingCommitHandshake::new(
        tx1.0,
        tx2.0,
        store_commit_lock(&shard_store),
    ));
    durability.arm_handshake(Arc::clone(&handshake));

    let eng1 = Arc::clone(&cluster.engine);
    let eng2 = Arc::clone(&cluster.engine);
    let s1_commit = s1.clone();
    let s2_commit = s2.clone();
    let hs_t2 = Arc::clone(&handshake);

    let h1 = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(eng1.commit_tx(&s1_commit, tx1))
    });
    let h2 = tokio::task::spawn_blocking(move || {
        hs_t2.wait_for_first_paused();
        tokio::runtime::Handle::current().block_on(eng2.commit_tx(&s2_commit, tx2))
    });

    h1.await.unwrap().unwrap();
    h2.await.unwrap().unwrap();

    // Verify observed contention at the serialization boundary, strict mutual exclusion, and order.
    assert!(handshake.contention_observed());
    assert!(!handshake.competing_overtook());
    assert_eq!(durability.max_in_flight(), 1);
    assert_eq!(durability.published_scopes(), vec![tx1.0, tx2.0]);

    let seq1 = gen1 + 1;
    let seq2 = gen1 + 2;
    assert_eq!(read_persisted_commit_seq(&shard_store).unwrap(), seq2);
    assert_eq!(cluster.engine.current_commit_seq(), seq2);
    drop(shard_store);

    // Full process restart / store reopen.
    let cluster = cluster.restart();
    let reopened_store = cluster.store_for_db("postgres");
    assert_eq!(read_persisted_commit_seq(&reopened_store).unwrap(), seq2);
    assert_eq!(cluster.engine.current_commit_seq(), seq2);

    // Latest value must be 'v3' (seq2), never overwritten by stale 'v2' (seq1).
    assert_eq!(
        query_single_text(&cluster.engine, &s, "SELECT val FROM items WHERE id = 1").await,
        "v3"
    );
    // Exact AS OF SYSTEM TIME history chaining across all three generations after reopen.
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM items AS OF SYSTEM TIME {gen1} WHERE id = 1"),
        )
        .await,
        "v1"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM items AS OF SYSTEM TIME {seq1} WHERE id = 1"),
        )
        .await,
        "v2"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM items AS OF SYSTEM TIME {seq2} WHERE id = 1"),
        )
        .await,
        "v3"
    );

    // Post-reopen write must advance monotonically to seq2 + 1 without colliding with seq2.
    cluster
        .engine
        .execute_statement(&s, "UPDATE items SET val = 'v4' WHERE id = 1", &[])
        .await
        .unwrap();
    let seq3 = seq2 + 1;
    assert_eq!(read_persisted_commit_seq(&reopened_store).unwrap(), seq3);
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM items AS OF SYSTEM TIME {seq2} WHERE id = 1"),
        )
        .await,
        "v3"
    );
    assert_eq!(
        query_single_text(&cluster.engine, &s, "SELECT val FROM items WHERE id = 1").await,
        "v4"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_commits_reverse_arrival_chains_history_monotonically_after_reopen() {
    let cluster = TestCluster::new();
    let s = sess("postgres");

    cluster
        .engine
        .execute_statement(&s, "CREATE TABLE kv (id INT PRIMARY KEY, val TEXT)", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&s, "INSERT INTO kv VALUES (1, 'init')", &[])
        .await
        .unwrap();

    let gen1 = cluster.engine.pin_time_travel("pin_rev").unwrap();
    let shard_store = cluster.store_for_db("postgres");
    let durability = cluster.router.durability_for(&shard_store);
    durability.reset_metrics();

    let tx1 = cluster
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;
    let tx2 = cluster
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;

    let mut s1 = s.clone();
    s1.tx_id = Some(tx1);
    let mut s2 = s.clone();
    s2.tx_id = Some(tx2);

    cluster
        .engine
        .execute_statement(&s1, "UPDATE kv SET val = 'from_tx1' WHERE id = 1", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&s2, "UPDATE kv SET val = 'from_tx2' WHERE id = 1", &[])
        .await
        .unwrap();

    // Force tx2 to enter the commit boundary first and pause until tx1 contends at the lock.
    let handshake = Arc::new(CompetingCommitHandshake::new(
        tx2.0,
        tx1.0,
        store_commit_lock(&shard_store),
    ));
    durability.arm_handshake(Arc::clone(&handshake));

    let eng1 = Arc::clone(&cluster.engine);
    let eng2 = Arc::clone(&cluster.engine);
    let s1_commit = s1.clone();
    let s2_commit = s2.clone();
    let hs_t1 = Arc::clone(&handshake);

    let h2 = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(eng2.commit_tx(&s2_commit, tx2))
    });
    let h1 = tokio::task::spawn_blocking(move || {
        hs_t1.wait_for_first_paused();
        tokio::runtime::Handle::current().block_on(eng1.commit_tx(&s1_commit, tx1))
    });

    h2.await.unwrap().unwrap();
    h1.await.unwrap().unwrap();

    assert!(handshake.contention_observed());
    assert!(!handshake.competing_overtook());
    assert_eq!(durability.max_in_flight(), 1);
    assert_eq!(durability.published_scopes(), vec![tx2.0, tx1.0]);

    let seq_tx2 = gen1 + 1;
    let seq_tx1 = gen1 + 2;
    drop(shard_store);

    let cluster = cluster.restart();
    let reopened_store = cluster.store_for_db("postgres");
    assert_eq!(read_persisted_commit_seq(&reopened_store).unwrap(), seq_tx1);
    assert_eq!(
        query_single_text(&cluster.engine, &s, "SELECT val FROM kv WHERE id = 1").await,
        "from_tx1"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM kv AS OF SYSTEM TIME {gen1} WHERE id = 1"),
        )
        .await,
        "init"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM kv AS OF SYSTEM TIME {seq_tx2} WHERE id = 1"),
        )
        .await,
        "from_tx2"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s,
            &format!("SELECT val FROM kv AS OF SYSTEM TIME {seq_tx1} WHERE id = 1"),
        )
        .await,
        "from_tx1"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cow_branch_commits_preserve_overlay_history_and_reopen_parity() {
    let cluster = TestCluster::new();
    let s_main = sess("postgres");

    cluster
        .engine
        .execute_statement(
            &s_main,
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
            &[],
        )
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&s_main, "INSERT INTO docs VALUES (1, 'base')", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&s_main, "CREATE DATABASE child TEMPLATE postgres", &[])
        .await
        .unwrap();
    let s_child = sess("child");
    cluster
        .engine
        .execute_statement(
            &s_child,
            "UPDATE docs SET val = 'child_v1' WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    // Create grandchild so `child` has an active child branch and records `\x82branch_ohist/`.
    cluster
        .engine
        .execute_statement(&s_main, "CREATE DATABASE grandchild TEMPLATE child", &[])
        .await
        .unwrap();
    let s_grandchild = sess("grandchild");

    let shard_store = cluster.store_for_db("child");
    let durability = cluster.router.durability_for(&shard_store);
    durability.reset_metrics();
    let seq_before = read_persisted_commit_seq(&shard_store).unwrap();

    let tx1 = cluster
        .engine
        .begin_tx(&s_child, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;
    let tx2 = cluster
        .engine
        .begin_tx(&s_child, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;

    let mut sc1 = s_child.clone();
    sc1.tx_id = Some(tx1);
    let mut sc2 = s_child.clone();
    sc2.tx_id = Some(tx2);

    cluster
        .engine
        .execute_statement(&sc1, "UPDATE docs SET val = 'child_v2' WHERE id = 1", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(&sc2, "UPDATE docs SET val = 'child_v3' WHERE id = 1", &[])
        .await
        .unwrap();

    let handshake = Arc::new(CompetingCommitHandshake::new(
        tx1.0,
        tx2.0,
        store_commit_lock(&shard_store),
    ));
    durability.arm_handshake(Arc::clone(&handshake));

    let eng1 = Arc::clone(&cluster.engine);
    let eng2 = Arc::clone(&cluster.engine);
    let hs_t2 = Arc::clone(&handshake);

    let h1 = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(eng1.commit_tx(&sc1, tx1))
    });
    let h2 = tokio::task::spawn_blocking(move || {
        hs_t2.wait_for_first_paused();
        tokio::runtime::Handle::current().block_on(eng2.commit_tx(&sc2, tx2))
    });

    h1.await.unwrap().unwrap();
    h2.await.unwrap().unwrap();

    assert!(handshake.contention_observed());
    assert!(!handshake.competing_overtook());
    assert_eq!(durability.max_in_flight(), 1);
    assert_eq!(durability.published_scopes(), vec![tx1.0, tx2.0]);
    assert_eq!(
        read_persisted_commit_seq(&shard_store).unwrap(),
        seq_before + 2
    );
    drop(shard_store);

    // Reopen and verify exact isolation across main, child, and grandchild.
    let cluster = cluster.restart();
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s_main,
            "SELECT val FROM docs WHERE id = 1"
        )
        .await,
        "base"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s_grandchild,
            "SELECT val FROM docs WHERE id = 1",
        )
        .await,
        "child_v1"
    );
    assert_eq!(
        query_single_text(
            &cluster.engine,
            &s_child,
            "SELECT val FROM docs WHERE id = 1",
        )
        .await,
        "child_v3"
    );
}

#[test]
fn commit_branch_mutations_locked_rejects_non_monotonic_seq_and_mismatched_guard() {
    let dir = tempfile::tempdir().unwrap();
    let g1 = Group::create_image(dir.path().join("s1.img"), 16 << 20).unwrap();
    let g2 = Group::create_image(dir.path().join("s2.img"), 16 << 20).unwrap();
    let s1 = Arc::new(Store::new(g1, Limits::default()).unwrap());
    let s2 = Arc::new(Store::new(g2, Limits::default()).unwrap());

    let lock1 = store_commit_lock(&s1);
    let lock2 = store_commit_lock(&s2);
    let noop = contracts::storage::NoopKvDurabilityPort;

    // Commit seq = 5 succeeds.
    {
        let guard1 = lock1.lock();
        commit_branch_mutations_locked(
            &guard1,
            BranchCommitRequest {
                store: &s1,
                durability: &noop,
                scope_id: 1,
                branch_name: None,
                commit_seq: 5,
                mutations: &[LogicalMutation::Put(b"k1".to_vec(), b"v5".to_vec())],
                outbox_records: &[],
            },
        )
        .unwrap();
    }
    assert_eq!(read_persisted_commit_seq(&s1).unwrap(), 5);

    // Non-monotonic seq <= 5 must fail closed without mutating RDB_COMMIT_SEQ_KEY or k1.
    {
        let guard1 = lock1.lock();
        let err = commit_branch_mutations_locked(
            &guard1,
            BranchCommitRequest {
                store: &s1,
                durability: &noop,
                scope_id: 2,
                branch_name: None,
                commit_seq: 4,
                mutations: &[LogicalMutation::Put(b"k1".to_vec(), b"stale".to_vec())],
                outbox_records: &[],
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    }
    assert_eq!(read_persisted_commit_seq(&s1).unwrap(), 5);
    let snap = s1.snapshot().unwrap();
    let v = snap.get_with(b"k1", |b| Ok(b.to_vec())).unwrap();
    assert_eq!(v.as_deref(), Some(b"v5".as_slice()));

    // Guard from s2 passed to s1 commit must fail closed.
    {
        let guard2 = lock2.lock();
        let err = commit_branch_mutations_locked(
            &guard2,
            BranchCommitRequest {
                store: &s1,
                durability: &noop,
                scope_id: 3,
                branch_name: None,
                commit_seq: 6,
                mutations: &[LogicalMutation::Put(b"k1".to_vec(), b"v6".to_vec())],
                outbox_records: &[],
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    }
    assert_eq!(read_persisted_commit_seq(&s1).unwrap(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_shard_commits_run_in_parallel_without_global_lock_contention() {
    let cluster = TestCluster::new();
    let s_main = sess("postgres");

    // Create databases until we find one routed to a different shard than `postgres`.
    let main_store = cluster.store_for_db("postgres");
    let mut other_db = None;
    for i in 0..32 {
        let name = format!("db_shard_{i}");
        cluster
            .engine
            .execute_statement(&s_main, &format!("CREATE DATABASE {name}"), &[])
            .await
            .unwrap();
        let st = cluster.store_for_db(&name);
        if st.id() != main_store.id() {
            other_db = Some((name, st));
            break;
        }
    }
    let (other_db_name, other_store) = other_db.expect("must find a distinct shard in K=4 cluster");
    let s_other = sess(&other_db_name);

    cluster
        .engine
        .execute_statement(&s_main, "CREATE TABLE t1 (id INT PRIMARY KEY, v TEXT)", &[])
        .await
        .unwrap();
    cluster
        .engine
        .execute_statement(
            &s_other,
            "CREATE TABLE t2 (id INT PRIMARY KEY, v TEXT)",
            &[],
        )
        .await
        .unwrap();

    // Arm a bounded 2-party rendezvous across both distinct shards' `before_write`.
    // Passing this rendezvous proves commits on different shards run truly in parallel;
    // any global lock regression fails promptly on timeout instead of deadlocking.
    let rendezvous = Arc::new(TimedRendezvous::new(Duration::from_secs(2)));
    cluster
        .router
        .durability_for(&main_store)
        .arm_parallel_rendezvous(Arc::clone(&rendezvous));
    cluster
        .router
        .durability_for(&other_store)
        .arm_parallel_rendezvous(Arc::clone(&rendezvous));

    let eng1 = Arc::clone(&cluster.engine);
    let eng2 = Arc::clone(&cluster.engine);
    let s1 = s_main.clone();
    let s2 = s_other.clone();

    let h1 = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(eng1.execute_statement(
            &s1,
            "INSERT INTO t1 VALUES (1, 'a')",
            &[],
        ))
    });
    let h2 = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(eng2.execute_statement(
            &s2,
            "INSERT INTO t2 VALUES (1, 'b')",
            &[],
        ))
    });

    h1.await.unwrap().unwrap();
    h2.await.unwrap().unwrap();
}

#[test]
fn timed_rendezvous_fails_promptly_when_peer_cannot_arrive() {
    let rendezvous = TimedRendezvous::new(Duration::from_millis(50));
    let start = std::time::Instant::now();
    let err = rendezvous.arrive().unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "timed rendezvous must fail promptly instead of hanging",
    );
}

mod branch_port {
    use super::*;
    use contracts::branch::*;
    use rdb::storage::branch_io::RdbBranchAdapter;

    fn requests() -> (CreateBranchReq, DiffBranchReq, MergeBranchReq) {
        let id = BranchId::parse("rdb/dev").unwrap();
        (
            CreateBranchReq {
                branch_id: id.clone(),
                scope: BranchScope::Database("postgres".into()),
                parent_branch: None,
                owner: None,
                as_of: None,
            },
            DiffBranchReq {
                source_branch: id.clone(),
                target_branch: BranchId::main(),
                cursor: None,
                limit: None,
            },
            MergeBranchReq {
                source_branch: id,
                target_branch: BranchId::main(),
                strategy: MergeStrategy::default(),
                merge_id: Some("apply-1".into()),
            },
        )
    }

    async fn sql(c: &TestCluster, db: &str, stmt: &str) {
        c.engine
            .execute_statement(&sess(db), stmt, &[])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn six_typed_changes_atomic_failure_and_retry_after_restart() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        sql(
            &c,
            "postgres",
            "INSERT INTO docs VALUES (1,'a'),(2,'b'),(3,'c')",
        )
        .await;
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let (create, mut diff, merge) = requests();
        port.create_branch(&create).unwrap();
        sql(&c, "dev", "INSERT INTO docs VALUES (4,'d'),(5,'e'),(6,'f')").await;
        sql(&c, "dev", "UPDATE docs SET val='updated' WHERE id < 3").await;
        sql(&c, "dev", "DELETE FROM docs WHERE id=3").await;
        diff.limit = Some(2);
        let mut entries = vec![];
        loop {
            let page = port.diff_branches(&diff).unwrap();
            entries.extend(page.entries);
            diff.cursor = page.next_cursor;
            if diff.cursor.is_none() {
                break;
            }
        }
        use BranchDiffKind::*;
        assert_eq!(
            entries.iter().map(|e| e.change).collect::<Vec<_>>(),
            [Modified, Modified, Deleted, Added, Added, Added]
        );
        for (i, entry) in entries.iter().enumerate() {
            assert_eq!(
                entry.key,
                DiffKey::Rdb {
                    database: "postgres".into(),
                    schema: "public".into(),
                    table: "docs".into(),
                    pk: vec![SqlValue::Int4(i as i32 + 1)]
                }
            );
        }
        let durability = c.router.durability_for(&c.store_for_db("postgres"));
        durability.reset_metrics();
        durability.reject_after.store(1, Ordering::SeqCst);
        assert!(port.merge_branch(&merge).is_err());
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT val FROM docs WHERE id=1").await,
            "a"
        );
        assert_eq!(c.engine.tx_manager().active_tx_count(), 0);
        let report = port.merge_branch(&merge).unwrap();
        assert_eq!(report.applied, 6);
        assert_eq!(durability.published_scopes().len(), 1);
        let c = c.restart();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        assert_eq!(port.merge_branch(&merge).unwrap(), report);
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT val FROM docs WHERE id=1").await,
            "updated"
        );
        assert_eq!(
            c.engine
                .execute_statement(&main, "SELECT * FROM docs", &[])
                .await
                .unwrap()
                .rows
                .len(),
            5
        );
    }

    #[tokio::test]
    async fn conflict_and_schema_drift_fail_before_publish() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        sql(&c, "postgres", "INSERT INTO docs VALUES (1,'a')").await;
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let (create, diff, merge) = requests();
        port.create_branch(&create).unwrap();
        sql(&c, "dev", "UPDATE docs SET val='branch' WHERE id=1").await;
        sql(&c, "postgres", "UPDATE docs SET val='main' WHERE id=1").await;
        let report = port.merge_branch(&merge).unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.applied, 0);
        sql(&c, "dev", "CREATE TABLE extra (id INT PRIMARY KEY)").await;
        assert!(matches!(
            port.diff_branches(&diff).unwrap().entries[0].key,
            DiffKey::RdbSchema { .. }
        ));
        assert!(
            port.merge_branch(&merge)
                .unwrap_err()
                .to_string()
                .contains("RdbSchemaDrift")
        );
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT val FROM docs WHERE id=1").await,
            "main"
        );
    }

    #[tokio::test]
    async fn missing_primary_key_is_never_skipped() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(&c, "postgres", "CREATE TABLE logs (val TEXT)").await;
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let (create, diff, merge) = requests();
        port.create_branch(&create).unwrap();
        for err in [
            port.diff_branches(&diff).unwrap_err(),
            port.merge_branch(&merge).unwrap_err(),
        ] {
            assert!(err.to_string().contains("RdbTableWithoutPrimaryKey"));
        }
    }

    #[tokio::test]
    async fn interrupted_clone_and_purge_resume_after_reopen() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        sql(&c, "postgres", "INSERT INTO docs VALUES (1,'base')").await;
        let (create, _, _) = requests();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        c.router
            .durability_for(&c.store_for_db("postgres"))
            .reject_after
            .store(2, Ordering::SeqCst);
        assert!(port.create_branch(&create).is_err());
        assert!(port.list_branches(None).unwrap().is_empty());
        let c = c.restart();
        sql(&c, "postgres", "UPDATE docs SET val='main' WHERE id=1").await;
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let meta = port.create_branch(&create).unwrap();
        assert_eq!(port.list_branches(None).unwrap(), [meta]);
        assert_eq!(
            query_single_text(&c.engine, &sess("dev"), "SELECT val FROM docs WHERE id=1").await,
            "base"
        );
        sql(&c, "dev", "UPDATE docs SET val='child' WHERE id=1").await;
        let delete = DeleteBranchReq {
            branch_id: create.branch_id,
        };
        c.router
            .durability_for(&c.store_for_db("postgres"))
            .reject_after
            .store(2, Ordering::SeqCst);
        assert!(port.delete_branch(&delete).is_err());
        let c = c.restart();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        assert!(port.list_branches(None).unwrap().is_empty());
        port.delete_branch(&delete).unwrap();
        assert!(c.slab.live.lock().is_empty());
        let snap = c.store_for_db("postgres").snapshot().unwrap();
        for p in [
            branch::keys::META,
            branch::keys::PIN,
            branch::keys::HIST,
            &branch::keys::branch_overlay_prefix(&delete.branch_id),
        ] {
            assert!(snap.scan_prefix(p, None, 1).unwrap().entries.is_empty());
        }
    }

    #[tokio::test]
    async fn timestamp_cut_ignores_interleaved_pool_generation_after_promotion() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        c.engine.pin_time_travel("retention").unwrap();
        sql(&c, "postgres", "INSERT INTO docs VALUES (1,'before')").await;
        let seq = c.engine.current_commit_seq();
        let time = model::time::Clock::now_ms(c.router.clock.as_ref());
        // Advance the volume generation independently of the SQL sequence.
        c.store_for_db("postgres").checkpoint().unwrap();
        let pool_generation = pool::branch::BranchStore::with_clock(
            c.store_for_db("postgres"),
            Arc::new(move || time),
            BranchFrameFormatSource::new_gjbr02(),
        )
        .put_main(b"non-sql", b"pool")
        .unwrap();
        assert_ne!(seq, pool_generation);
        assert_eq!(
            branch::view::resolve_as_of_snapshot(
                &c.store_for_db("postgres").snapshot().unwrap(),
                AsOfPoint::TimestampMs(time)
            )
            .unwrap(),
            pool_generation
        );
        sql(&c, "postgres", "INSERT INTO docs VALUES (2,'after')").await;
        sql(&c, "postgres", "UPDATE docs SET val='later' WHERE id=1").await;
        let (mut create, _, _) = requests();
        create.as_of = Some(AsOfPoint::TimestampMs(time));
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let meta = port.create_branch(&create).unwrap();
        assert_eq!(meta.base_generation, seq);
        assert_eq!(
            port.resolve_as_of(AsOfPoint::TimestampMs(time)).unwrap(),
            seq
        );
        // Seed unrelated service records in two other shared shard catalogs.
        for (idx, scope) in [
            BranchScope::Bucket("demo".into()),
            BranchScope::Table("orders".into()),
        ]
        .into_iter()
        .enumerate()
        {
            let sibling = BranchRef {
                branch_id: BranchId::parse(format!("other-{idx}")).unwrap(),
                scope,
                ..meta.clone()
            };
            let key = branch::keys::branch_meta_key(&sibling.branch_id);
            let value =
                branch::codec::encode_branch_ref(&sibling, BranchFrameFormat::Gjbr02).unwrap();
            c.stores[idx]
                .commit_kv_ops(
                    &[volume::KvOp::Put(&key, &value)],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
        }
        assert_eq!(port.list_branches(None).unwrap().len(), 3);
        let c = c.restart();
        assert_eq!(
            query_single_text(&c.engine, &sess("dev"), "SELECT val FROM docs").await,
            "before"
        );
        // Project the complete committed shard cut onto independent follower
        // volumes. The SQL catalog is independently reopened on promotion.
        let mut paths = Vec::new();
        for (idx, source) in c.stores.iter().enumerate() {
            let path = c.dir.path().join(format!("follower-{idx}.img"));
            let dest = Store::new(
                Group::create_image(&path, 16 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap();
            let snap = source.snapshot().unwrap();
            let mut cursor = None;
            loop {
                let page = snap.scan(cursor.as_deref(), 64).unwrap();
                if page.entries.is_empty() {
                    break;
                }
                let ops = page
                    .entries
                    .iter()
                    .map(|(k, v)| volume::KvOp::Put(k, v))
                    .collect::<Vec<_>>();
                dest.commit_kv_ops(&ops, volume::DEFAULT_KV_COMMIT_TIMEOUT)
                    .unwrap();
                cursor = page.entries.last().map(|(k, _)| k.clone());
            }
            paths.push(path);
        }
        let c = TestCluster {
            shard_paths: paths,
            ..c
        }
        .restart();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        assert_eq!(port.list_branches(Some(&create.scope)).unwrap(), [meta]);
        assert_eq!(
            query_single_text(&c.engine, &sess("dev"), "SELECT val FROM docs").await,
            "before"
        );
        assert!(c.slab.live.lock().is_empty());
    }

    #[tokio::test]
    async fn late_unique_violation_rolls_back_staged_insert() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        sql(&c, "postgres", "CREATE UNIQUE INDEX uq_docs ON docs (val)").await;
        let (create, _, merge) = requests();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        port.create_branch(&create).unwrap();
        sql(
            &c,
            "dev",
            "INSERT INTO docs VALUES (1,'first'),(2,'collision')",
        )
        .await;
        sql(&c, "postgres", "INSERT INTO docs VALUES (3,'collision')").await;
        let err = port.merge_branch(&merge).unwrap_err();
        assert!(err.to_string().contains("unique"), "{err}");
        assert_eq!(c.engine.tx_manager().active_unique_reservation_count(), 0);
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT val FROM docs").await,
            "collision"
        );
        assert!(c.slab.live.lock().is_empty());
    }

    #[tokio::test]
    async fn second_page_conflict_leaves_main_and_checkpoint_untouched() {
        let c = TestCluster::with_config(RdbConfig {
            max_query_bytes: 1024,
            ..Default::default()
        });
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        sql(
            &c,
            "postgres",
            "INSERT INTO docs VALUES (1,'first'),(2,'second')",
        )
        .await;
        let (create, mut diff, merge) = requests();
        assert_eq!(merge.strategy, MergeStrategy::FailOnConflict);
        let port = RdbBranchAdapter::new(&c.engine, &main);
        port.create_branch(&create).unwrap();
        let value = "a".repeat(650);
        sql(
            &c,
            "dev",
            &format!("UPDATE docs SET val='{value}' WHERE id <= 2"),
        )
        .await;
        sql(&c, "postgres", "UPDATE docs SET val='main' WHERE id=2").await;

        let first = port.diff_branches(&diff).unwrap();
        assert_eq!(first.entries.len(), 1);
        diff.cursor = Some(first.next_cursor.unwrap());
        let second = port.diff_branches(&diff).unwrap();
        assert_eq!(second.entries.len(), 1);
        assert!(second.next_cursor.is_none());

        let store = c.store_for_db("postgres");
        let durability = c.router.durability_for(&store);
        durability.reset_metrics();
        let report = port.merge_branch(&merge).unwrap();
        assert_eq!(report.conflicts, second.entries);
        assert_eq!(report.applied, 0);
        assert_eq!(report.committed_generation, None);
        assert!(durability.published_scopes().is_empty());
        let key = branch::keys::branch_merge_key(merge.merge_id.as_deref().unwrap()).unwrap();
        assert!(
            store
                .snapshot()
                .unwrap()
                .get_with(&key, |_| Ok(()))
                .unwrap()
                .is_none()
        );
        for (id, expected) in [(1, "first"), (2, "main")] {
            assert_eq!(
                query_single_text(
                    &c.engine,
                    &main,
                    &format!("SELECT val FROM docs WHERE id={id}")
                )
                .await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn page_two_retry_rejects_source_changes_across_cursor_after_restart() {
        let c = TestCluster::with_config(RdbConfig {
            max_query_bytes: 1024,
            ..Default::default()
        });
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        let (create, _, merge) = requests();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        port.create_branch(&create).unwrap();
        let value = "a".repeat(650);
        sql(
            &c,
            "dev",
            &format!("INSERT INTO docs VALUES (1,'{value}'),(2,'{value}')"),
        )
        .await;
        let durability = c.router.durability_for(&c.store_for_db("postgres"));
        durability.reset_metrics();
        durability.reject_after.store(2, Ordering::SeqCst);
        assert!(
            port.merge_branch(&merge)
                .unwrap_err()
                .to_string()
                .contains("injected durability failure")
        );
        assert_eq!(durability.published_scopes().len(), 1);
        let c = c.restart();
        sql(&c, "dev", "UPDATE docs SET val='changed' WHERE id <= 2").await;
        let c = c.restart();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        assert!(
            port.merge_branch(&merge)
                .unwrap_err()
                .to_string()
                .contains("source changed")
        );
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT val FROM docs").await,
            value
        );
        for id in [1, 2] {
            assert_eq!(
                query_single_text(
                    &c.engine,
                    &sess("dev"),
                    &format!("SELECT val FROM docs WHERE id={id}")
                )
                .await,
                "changed"
            );
        }
    }

    #[tokio::test]
    async fn releases_later_unique_owner_before_earlier_claim() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT UNIQUE)",
        )
        .await;
        sql(&c, "postgres", "INSERT INTO docs VALUES (2,'x')").await;
        let (create, _, merge) = requests();
        let port = RdbBranchAdapter::new(&c.engine, &main);
        port.create_branch(&create).unwrap();
        sql(&c, "dev", "DELETE FROM docs WHERE id=2").await;
        sql(&c, "dev", "INSERT INTO docs VALUES (1,'x')").await;
        assert_eq!(port.merge_branch(&merge).unwrap().applied, 2);
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT val FROM docs WHERE id=1").await,
            "x"
        );
        assert_eq!(
            c.engine
                .execute_statement(&main, "SELECT * FROM docs", &[])
                .await
                .unwrap()
                .rows
                .len(),
            1
        );
        assert_eq!(c.engine.tx_manager().active_unique_reservation_count(), 0);
    }

    #[tokio::test]
    async fn legacy_template_upgrades_once_and_drops_after_reopen() {
        use branch::keys;
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
        )
        .await;
        sql(&c, "postgres", "INSERT INTO docs VALUES (1,'base')").await;
        sql(&c, "postgres", "CREATE DATABASE dev TEMPLATE postgres").await;
        sql(&c, "dev", "UPDATE docs SET val='old' WHERE id=1").await;
        let (create, _, _) = requests();
        let id = &create.branch_id;
        let mut meta = RdbBranchAdapter::new(&c.engine, &main)
            .get_branch(id)
            .unwrap();
        meta.scope = BranchScope::Namespace("dev".into());
        let encoded = branch::codec::encode_branch_ref(&meta, BranchFrameFormat::Gjbr01).unwrap();
        c.store_for_db("postgres")
            .commit_kv_ops(
                &[volume::KvOp::Put(&keys::branch_meta_key(id), &encoded)],
                volume::DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap();
        let c = c.restart();
        let durability = c.router.durability_for(&c.store_for_db("postgres"));
        durability.reject_after.store(1, Ordering::SeqCst);
        assert!(
            c.engine
                .execute_statement(&sess("dev"), "UPDATE docs SET val='failed' WHERE id=1", &[])
                .await
                .is_err()
        );
        assert_eq!(
            RdbBranchAdapter::new(&c.engine, &main)
                .get_branch(id)
                .unwrap(),
            meta
        );
        sql(&c, "dev", "UPDATE docs SET val='new' WHERE id=1").await;
        let c = c.restart();
        meta.scope = create.scope;
        assert_eq!(
            RdbBranchAdapter::new(&c.engine, &main)
                .get_branch(id)
                .unwrap(),
            meta
        );
        assert_eq!(
            query_single_text(&c.engine, &sess("dev"), "SELECT val FROM docs").await,
            "new"
        );
        sql(&c, "postgres", "DROP DATABASE dev").await;
        assert!(
            c.engine
                .catalog()
                .get_database("default", "dev")
                .unwrap()
                .is_none()
        );
        let snap = c.store_for_db("postgres").snapshot().unwrap();
        for prefix in [
            keys::META,
            keys::PIN,
            keys::HIST,
            &keys::branch_state_key(id),
            &keys::branch_overlay_prefix(id),
            &keys::branch_ohist_branch_prefix(id),
        ] {
            assert!(
                snap.scan_prefix(prefix, None, 1)
                    .unwrap()
                    .entries
                    .is_empty()
            );
        }
        assert!(c.slab.live.lock().is_empty());
    }
}
