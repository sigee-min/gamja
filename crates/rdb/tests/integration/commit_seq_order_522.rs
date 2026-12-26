//! Regression & concurrency tests for GitHub issue #522:
//! Preserve monotonic commit sequence order, history pre-image chaining, and `AS OF SYSTEM TIME`
//! accuracy across concurrent writes, COW branches, and store reopen on a `K = 4` cluster.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    storage::KvDurabilityPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
use rdb::{
    RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database,
    storage::branch_io::{StoreCommitLock, read_persisted_commit_seq, store_commit_lock},
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

const SHARD_COUNT: usize = 4;

use contracts_test_support::MemSlab;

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

/// Configurable `KvDurabilityPort` used to inject deterministic handshakes into `before_write`
/// and assert mutual exclusion + publication order per shard store.
struct BarrierDurabilityPort {
    after: contracts_test_support::Fault,
    reject_after: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    published_scopes: Mutex<Vec<u64>>,
    handshake: Mutex<Option<Arc<CompetingCommitHandshake>>>,
}

impl BarrierDurabilityPort {
    fn new() -> Self {
        Self {
            after: Default::default(),
            reject_after: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            published_scopes: Mutex::new(Vec::new()),
            handshake: Mutex::new(None),
        }
    }

    fn arm_handshake(&self, handshake: Arc<CompetingCommitHandshake>) {
        *self.handshake.lock() = Some(handshake);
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
        self.after.check()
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

struct LogicalClock {
    next: AtomicUsize,
    fixed_ms: AtomicU64,
}
impl model::time::Clock for LogicalClock {
    fn now_ms(&self) -> u64 {
        let fixed = self.fixed_ms.load(Ordering::SeqCst);
        if fixed != 0 {
            return fixed;
        }
        2_000_000_000_000 + self.next.fetch_add(1, Ordering::SeqCst) as u64
    }
}

struct TestCluster {
    dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    config: RdbConfig,
    stores: Vec<Arc<Store>>,
    _cat_store: Arc<Store>,
    router: Arc<K4BarrierRouter>,
    slab: Arc<MemSlab>,
    cat_slab: Arc<MemSlab>,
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
        let slab = Arc::new(MemSlab::default());
        let cat_slab = Arc::new(MemSlab::default());
        let (stores, cat_store, router, engine) = Self::open_inner(
            &shard_paths,
            &cat_path,
            true,
            &slab,
            &cat_slab,
            config.clone(),
        )
        .unwrap();
        Self {
            dir,
            shard_paths,
            cat_path,
            config,
            stores,
            _cat_store: cat_store,
            router,
            slab,
            cat_slab,
            engine,
        }
    }

    #[allow(clippy::type_complexity)]
    fn open_inner(
        shard_paths: &[PathBuf],
        cat_path: &Path,
        create: bool,
        slab: &Arc<MemSlab>,
        cat_slab: &Arc<MemSlab>,
        config: RdbConfig,
    ) -> contracts::rdb::RdbResult<(
        Vec<Arc<Store>>,
        Arc<Store>,
        Arc<K4BarrierRouter>,
        Arc<RdbEngine>,
    )> {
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
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> = tbl_engine.clone();
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let router = Arc::new(K4BarrierRouter {
            clock: Arc::new(LogicalClock {
                next: AtomicUsize::new(0),
                fixed_ms: AtomicU64::new(0),
            }),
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
        )?;
        Ok((stores, cat_store, router, engine))
    }

    fn restart(self) -> Self {
        let Self {
            dir,
            shard_paths,
            cat_path,
            config,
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
            config.clone(),
        )
        .unwrap();
        Self {
            dir,
            shard_paths,
            cat_path,
            config,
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
    let base_ms = 2_000_000_001_000u64;
    cluster
        .router
        .clock
        .fixed_ms
        .store(base_ms, Ordering::SeqCst);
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

    // Negative AS OF generations fail with 22P02 consistently with text '-1', including joins.
    let bad = (
        RdbErrorCode::InvalidTextRepresentation,
        "22P02",
        "invalid AS OF SYSTEM TIME value '-1'",
    );
    for (expr, param) in [
        ("-1", None),
        ("(-1)::smallint", None),
        ("(-1)::int", None),
        ("(-1)::bigint", None),
        ("'-1'", None),
        ("$1", Some(RdbValue::Int2(-1))),
        ("$1", Some(RdbValue::Int4(-1))),
        ("$1", Some(RdbValue::Int8(-1))),
    ] {
        let params: Vec<RdbValue> = param.into_iter().collect();
        for sql in [
            format!("SELECT val FROM items AS OF SYSTEM TIME {expr} WHERE id = 1"),
            format!(
                "SELECT j.val FROM items i JOIN items j AS OF SYSTEM TIME {expr} ON j.id = i.id WHERE i.id = 1"
            ),
        ] {
            let e = cluster
                .engine
                .execute_statement(&s, &sql, &params)
                .await
                .unwrap_err();
            assert_eq!((e.code, e.sqlstate(), e.message.as_str()), bad, "{sql}");
        }
    }
    let zero = "SELECT val FROM items AS OF SYSTEM TIME 0 WHERE id = 1";
    let join_ok = format!(
        "SELECT j.val FROM items i JOIN items j AS OF SYSTEM TIME {gen1} ON j.id = i.id WHERE i.id = 1"
    );
    assert_eq!(query_single_text(&cluster.engine, &s, zero).await, "v1");
    assert_eq!(query_single_text(&cluster.engine, &s, &join_ok).await, "v1");

    // Preserve RFC3339 milliseconds across text, typed timestamps, joins, and reopen.
    let clk = &cluster.router.clock.fixed_ms;
    for (offset_ms, val) in [(1, "v5"), (750, "v6")] {
        clk.store(base_ms + offset_ms, Ordering::SeqCst);
        let upd = format!("UPDATE items SET val = '{val}' WHERE id = 1");
        cluster
            .engine
            .execute_statement(&s, &upd, &[])
            .await
            .unwrap();
    }
    let body = RdbValue::Text("x".repeat(12000));
    let port = cluster.router.durability_for(&reopened_store);
    port.after.fail_io_after(0, "lost insert reply");
    let insert = "INSERT INTO items VALUES (2, $1)";
    assert!(
        cluster
            .engine
            .execute_statement(&s, insert, std::slice::from_ref(&body))
            .await
            .is_err()
    );
    drop(reopened_store);
    let cluster = cluster.restart();
    let row = cluster
        .engine
        .execute_statement(&s, "SELECT val FROM items WHERE id=2", &[])
        .await;
    assert_eq!(cluster.slab.live_refcounts(), 1);
    assert_eq!(row.unwrap().rows[0].values[0], body);
    let eng = &cluster.engine;
    let t = (base_ms * 1_000) as i64;
    for (text, us, expected) in [
        ("'1970-01-01T00:00:00Z'", 0, Ok("")),
        ("'2033-05-18T03:33:21Z'", t, Ok("v4")),
        ("'2033-05-18T03:33:21.000999Z'", t + 999, Ok("v4")),
        ("'2033-05-18T03:33:21.001Z'", t + 1_000, Ok("v5")),
        ("'2033-05-18T03:33:21.750Z'", t + 750_000, Ok("v6")),
        ("'2033-05-18T03:33:21.999Z'", t + 999_000, Ok("v6")),
        ("'1969-12-31T23:59:59Z'", -1_000_000, Err(())),
        ("'1969-12-31T23:59:59.999000Z'", -1_000, Err(())),
        ("'1969-12-31T23:59:59.999999Z'", -1, Err(())),
    ] {
        for (expr, params) in [
            (text, vec![]),
            ("$1", vec![RdbValue::Timestamp(us)]),
            ("$1", vec![RdbValue::Timestamptz(us)]),
        ] {
            for sql in [
                format!("SELECT val FROM items AS OF SYSTEM TIME {expr} WHERE id = 1"),
                format!(
                    "SELECT j.val FROM items i JOIN items j AS OF SYSTEM TIME {expr} ON j.id = i.id WHERE i.id = 1"
                ),
            ] {
                match (expected, eng.execute_statement(&s, &sql, &params).await) {
                    (Ok(""), Err(e)) => assert_eq!(e.code, RdbErrorCode::UndefinedObject, "{sql}"),
                    (Ok(v), Ok(r)) => {
                        assert_eq!(r.rows[0].values[0], RdbValue::Text(v.into()), "{sql}")
                    }
                    (Err(()), Err(e)) => assert_eq!(
                        (e.code, e.sqlstate(), e.message),
                        (
                            bad.0,
                            bad.1,
                            format!("invalid AS OF SYSTEM TIME value {text}")
                        ),
                        "{sql}"
                    ),
                    (_, other) => panic!("unexpected result for `{sql}`: {other:?}"),
                }
            }
        }
    }
    for bad_ts in [
        "1969-12-31T23:59:59Z",
        "1969-12-31T23:59:59.999Z",
        "2033-05-18T03:33:21.Z",
    ] {
        let sql = format!("SELECT val FROM items AS OF SYSTEM TIME '{bad_ts}' WHERE id = 1");
        let e = eng.execute_statement(&s, &sql, &[]).await.unwrap_err();
        let msg = format!("invalid AS OF SYSTEM TIME value '{bad_ts}'");
        assert_eq!(
            (e.code, e.sqlstate(), e.message.as_str()),
            (bad.0, bad.1, msg.as_str()),
            "{sql}"
        );
    }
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

#[tokio::test]
async fn corrupt_commit_seq_fails_closed_and_healthy_reopen_exposes_max() {
    use rdb::storage::branch_io::RDB_COMMIT_SEQ_KEY as K;
    use volume::{DEFAULT_KV_COMMIT_TIMEOUT as TO, KvOp};
    let c = TestCluster::new();
    assert_eq!(c.engine.current_commit_seq(), 1);
    drop((c.engine, c.router, c.stores, c._cat_store));
    let (ps, cat, sl, cs, cfg) = (&c.shard_paths, &c.cat_path, &c.slab, &c.cat_slab, &c.config);
    let rw = |put: &[&[u8]]| -> Vec<Option<Vec<u8>>> {
        let mut out = vec![];
        for (i, p) in ps.iter().chain([cat]).enumerate() {
            let s = Store::new(
                Group::open(std::slice::from_ref(p)).unwrap(),
                Limits::default(),
            )
            .unwrap();
            if let Some(v) = put.get(i) {
                s.commit_kv_ops(&[KvOp::Put(K, v)], TO).unwrap();
            }
            let v = s.snapshot().unwrap().get_with(K, |b| Ok(b.to_vec()));
            out.push(v.unwrap());
        }
        out
    };
    let [s7, s12, s42] = [7u64, 12, 42].map(u64::to_be_bytes);
    let (s7, s12, s42, bad) = (&s7[..], &s12[..], &s42[..], &b"bad"[..]);
    for (vals, want) in [
        ([s7, bad, s42], None),
        ([bad, s12, s42], None),
        ([s7, s12, s42], Some(42)),
        ([s42, s12, s7], Some(42)),
    ] {
        let before = rw(&vals);
        let res = TestCluster::open_inner(ps, cat, false, sl, cs, cfg.clone());
        let Some(seq) = want else {
            let m = res.err().unwrap().to_string();
            assert!(m.contains("corrupt RDB persisted commit_seq length"), "{m}");
            assert_eq!(rw(&[]), before);
            continue;
        };
        let eng = res.unwrap().3;
        assert_eq!(eng.current_commit_seq(), seq);
        if vals[0] == s42 {
            let s = sess("postgres");
            let ddl = "CREATE TABLE t_seq (id INT PRIMARY KEY)";
            eng.execute_statement(&s, ddl, &[]).await.unwrap();
            let ins = "INSERT INTO t_seq VALUES (1)";
            eng.execute_statement(&s, ins, &[]).await.unwrap();
            assert!(eng.current_commit_seq() > seq);
        }
    }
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
    async fn merge_enforces_inbound_foreign_keys() {
        let c = TestCluster::new();
        let main = sess("postgres");
        sql(
            &c,
            "postgres",
            "CREATE TABLE parents (id INT PRIMARY KEY, label TEXT)",
        )
        .await;
        sql(
            &c,
            "postgres",
            "CREATE TABLE children (id INT PRIMARY KEY, pid INT REFERENCES parents(id))",
        )
        .await;
        sql(
            &c,
            "postgres",
            "INSERT INTO parents VALUES (1, 'a'), (2, 'b')",
        )
        .await;
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let (create, _, merge) = requests();
        port.create_branch(&create).unwrap();

        // Branch deletes parent 1 and updates non-key column of parent 2.
        sql(&c, "dev", "DELETE FROM parents WHERE id = 1").await;
        sql(&c, "dev", "UPDATE parents SET label = 'b2' WHERE id = 2").await;
        // Main inserts children referencing both parents after branch creation.
        sql(
            &c,
            "postgres",
            "INSERT INTO children VALUES (10, 1), (20, 2)",
        )
        .await;

        let err = port.merge_branch(&merge).unwrap_err();
        assert!(
            err.to_string().contains("foreign key") || err.to_string().contains("23503"),
            "expected FK violation on merge, got: {err}"
        );
        // Reject leaves parent 1, parent 2, and children intact.
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT label FROM parents WHERE id=1").await,
            "a"
        );
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT label FROM parents WHERE id=2").await,
            "b"
        );

        // Removing the referencing child lets the merge succeed, including the non-key update on parent 2.
        sql(&c, "postgres", "DELETE FROM children WHERE id = 10").await;
        let report = port.merge_branch(&merge).unwrap();
        assert_eq!(report.applied, 2);
        assert_eq!(
            query_single_text(&c.engine, &main, "SELECT label FROM parents WHERE id=2").await,
            "b2"
        );
        assert_eq!(
            c.engine
                .execute_statement(&main, "SELECT id FROM parents WHERE id = 1", &[])
                .await
                .unwrap()
                .rows
                .len(),
            0
        );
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
        assert!(c.slab.live_extents() == 0);
        let snap = c.store_for_db("postgres").snapshot().unwrap();
        for p in [
            branch::keys::META,
            contracts::branch_cow::pins::PREFIX,
            branch::keys::HIST,
            &branch::keys::branch_overlay_prefix(&delete.branch_id),
        ] {
            assert!(snap.scan_prefix(p, None, 1).unwrap().entries.is_empty());
        }
    }

    struct RestoreFixture {
        restore_req: MergeBranchReq,
        safety_generation: u64,
        expected: Vec<(i32, String)>,
        expected_codes: Vec<(i32, String, String)>,
    }

    fn branch_req(name: &str) -> CreateBranchReq {
        CreateBranchReq {
            branch_id: BranchId::parse(name).unwrap(),
            scope: BranchScope::Database("postgres".into()),
            parent_branch: None,
            owner: None,
            as_of: None,
        }
    }

    /// Seeds `total_rows` rows where `boundary_id` has retained history on both
    /// sides of `rdb/restore-base`, and every row `1..=total_rows` (including the
    /// final sentinel row) is mutated after the base so restore must touch all of them.
    async fn seed_restore_fixture(
        c: &TestCluster,
        total_rows: i32,
        boundary_id: i32,
        pad_len: usize,
        with_unique: bool,
    ) -> RestoreFixture {
        let main = sess("postgres");
        let port = RdbBranchAdapter::new(&c.engine, &main);
        let pad = "x".repeat(pad_len);
        if with_unique {
            sql(
                c,
                "postgres",
                "CREATE TABLE docs (id INT PRIMARY KEY, code TEXT UNIQUE, val TEXT)",
            )
            .await;
            let values = (1..=total_rows)
                .map(|id| format!("({id}, 'c0-{id:03}', 'v0-{id:03}-{pad}')"))
                .collect::<Vec<_>>()
                .join(",");
            sql(c, "postgres", &format!("INSERT INTO docs VALUES {values}")).await;
        } else {
            sql(
                c,
                "postgres",
                "CREATE TABLE docs (id INT PRIMARY KEY, val TEXT)",
            )
            .await;
            let values = (1..=total_rows)
                .map(|id| format!("({id}, 'v0-{id:03}-{pad}')"))
                .collect::<Vec<_>>()
                .join(",");
            sql(c, "postgres", &format!("INSERT INTO docs VALUES {values}")).await;
        }

        // Pin history before updating `boundary_id` so `boundary_id` retains a
        // history entry at or before `rdb/restore-base`.
        port.create_branch(&branch_req("rdb/pin-early")).unwrap();
        if with_unique {
            sql(
                c,
                "postgres",
                &format!(
                    "UPDATE docs SET code='cbase-{boundary_id:03}', val='base-{boundary_id:03}-{pad}' WHERE id={boundary_id}"
                ),
            )
            .await;
        } else {
            sql(
                c,
                "postgres",
                &format!(
                    "UPDATE docs SET val='base-{boundary_id:03}-{pad}' WHERE id={boundary_id}"
                ),
            )
            .await;
        }

        let restore_base = port.create_branch(&branch_req("rdb/restore-base")).unwrap();

        // Mutate every row after `rdb/restore-base` so `boundary_id` has history
        // on both sides of `base_generation` and all rows are eligible for restore.
        if with_unique {
            // Two-step shift so unique codes rotate across the page boundary without
            // colliding mid-statement, forcing unique-index transfer during restore.
            sql(c, "postgres", "UPDATE docs SET code = 'tmp-' || code").await;
            for id in 1..=total_rows {
                let next_id = if id == total_rows { 1 } else { id + 1 };
                let target_code = if next_id == boundary_id {
                    format!("cbase-{next_id:03}")
                } else {
                    format!("c0-{next_id:03}")
                };
                sql(
                    c,
                    "postgres",
                    &format!(
                        "UPDATE docs SET code='{target_code}', val='after-{id:03}-{pad}' WHERE id={id}"
                    ),
                )
                .await;
            }
        } else {
            for id in 1..=total_rows {
                sql(
                    c,
                    "postgres",
                    &format!("UPDATE docs SET val='after-{id:03}-{pad}' WHERE id={id}"),
                )
                .await;
            }
        }

        let safety = port.create_branch(&branch_req("rdb/safety")).unwrap();
        let expected = (1..=total_rows)
            .map(|id| {
                let val = if id == boundary_id {
                    format!("base-{id:03}-{pad}")
                } else {
                    format!("v0-{id:03}-{pad}")
                };
                (id, val)
            })
            .collect();
        let expected_codes = (1..=total_rows)
            .map(|id| {
                let (code, val) = if id == boundary_id {
                    (format!("cbase-{id:03}"), format!("base-{id:03}-{pad}"))
                } else {
                    (format!("c0-{id:03}"), format!("v0-{id:03}-{pad}"))
                };
                (id, code, val)
            })
            .collect();
        RestoreFixture {
            restore_req: MergeBranchReq {
                source_branch: restore_base.branch_id,
                target_branch: BranchId::main(),
                strategy: MergeStrategy::PreferBranch,
                merge_id: Some("restore-page-boundary".into()),
            },
            safety_generation: safety.base_generation,
            expected,
            expected_codes,
        }
    }

    async fn read_docs(c: &TestCluster) -> Vec<(i32, String)> {
        let res = c
            .engine
            .execute_statement(
                &sess("postgres"),
                "SELECT id, val FROM docs ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        res.rows
            .into_iter()
            .map(|row| match (row.values.first(), row.values.get(1)) {
                (Some(RdbValue::Int4(id)), Some(RdbValue::Text(val))) => (*id, val.clone()),
                other => panic!("unexpected docs row: {other:?}"),
            })
            .collect()
    }

    async fn read_docs_with_codes(c: &TestCluster) -> Vec<(i32, String, String)> {
        let res = c
            .engine
            .execute_statement(
                &sess("postgres"),
                "SELECT id, code, val FROM docs ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        res.rows
            .into_iter()
            .map(
                |row| match (row.values.first(), row.values.get(1), row.values.get(2)) {
                    (
                        Some(RdbValue::Int4(id)),
                        Some(RdbValue::Text(code)),
                        Some(RdbValue::Text(val)),
                    ) => (*id, code.clone(), val.clone()),
                    other => panic!("unexpected docs row: {other:?}"),
                },
            )
            .collect()
    }

    fn run_restore(c: &TestCluster, fx: &RestoreFixture) -> model::Result<MergeReport> {
        let main = sess("postgres");
        RdbBranchAdapter::new(&c.engine, &main).merge_pass(
            &fx.restore_req,
            MergePass::Restore {
                safety_generation: fx.safety_generation,
            },
            || Ok(()),
        )
    }

    fn assert_full_restore(report: &MergeReport, total: i32) {
        assert_eq!(report.applied, total as u64);
        assert_eq!(report.skipped, 0);
        assert!(report.conflicts.is_empty());
    }

    async fn run_uninterrupted_restore(
        config: Option<RdbConfig>,
        total: i32,
        boundary: i32,
        pad_len: usize,
    ) -> (TestCluster, RestoreFixture, MergeReport) {
        let c = config.map_or_else(TestCluster::new, TestCluster::with_config);
        let fx = seed_restore_fixture(&c, total, boundary, pad_len, false).await;
        let durability = c.router.durability_for(&c.store_for_db("postgres"));
        durability.reset_metrics();
        let report = run_restore(&c, &fx).unwrap();
        assert_full_restore(&report, total);
        assert_eq!(durability.published_scopes().len(), 2);
        (c, fx, report)
    }

    async fn run_interrupted_restore(
        config: Option<RdbConfig>,
        total: i32,
        boundary: i32,
        pad_len: usize,
        unique_code: bool,
        reject_after: usize,
    ) -> (TestCluster, RestoreFixture, model::Error) {
        let c = config.map_or_else(TestCluster::new, TestCluster::with_config);
        let fx = seed_restore_fixture(&c, total, boundary, pad_len, unique_code).await;
        let durability = c.router.durability_for(&c.store_for_db("postgres"));
        durability.reset_metrics();
        durability
            .reject_after
            .store(reject_after, Ordering::SeqCst);
        let err = run_restore(&c, &fx).unwrap_err();
        assert_eq!(durability.published_scopes().len(), 1);
        (c, fx, err)
    }

    fn restart_and_resume_restore(
        c: TestCluster,
        fx: &RestoreFixture,
        total: i32,
    ) -> (TestCluster, MergeReport, usize) {
        let c = c.restart();
        let durability = c.router.durability_for(&c.store_for_db("postgres"));
        durability.reset_metrics();
        let resumed = run_restore(&c, fx).unwrap();
        assert_full_restore(&resumed, total);
        let scopes = durability.published_scopes().len();
        (c, resumed, scopes)
    }

    #[tokio::test]
    async fn restore_keeps_first_unconsumed_row_across_row_page_boundary_uninterrupted_and_reopen()
    {
        let total = RdbBranchAdapter::MERGE_PAGE_ROWS as i32 + 2;
        let boundary = RdbBranchAdapter::MERGE_PAGE_ROWS as i32 + 1;
        let main = sess("postgres");

        // 1. Uninterrupted restore across the 32-row page boundary.
        let (c, fx, report) = run_uninterrupted_restore(None, total, boundary, 8).await;
        assert_eq!(read_docs(&c).await, fx.expected);
        // Replaying the completed merge_id must be idempotent with no duplicate work.
        assert_eq!(run_restore(&c, &fx).unwrap(), report);

        // 2. Stop after the first committed page, reopen from disk, and resume.
        // Allow page 1 to commit durably, then fail page 2 before commit.
        let (c, fx, err) = run_interrupted_restore(None, total, boundary, 8, false, 2).await;
        assert!(err.to_string().contains("injected durability failure"));
        assert_eq!(
            query_single_text(
                &c.engine,
                &main,
                &format!("SELECT val FROM docs WHERE id={boundary}")
            )
            .await,
            format!("after-{boundary:03}-xxxxxxxx")
        );

        let (c, resumed, scopes) = restart_and_resume_restore(c, &fx, total);
        assert_eq!(scopes, 1);
        assert_eq!(read_docs(&c).await, fx.expected);
        assert_eq!(run_restore(&c, &fx).unwrap(), resumed);
    }

    async fn read_docs_by_id(c: &TestCluster, total_rows: i32) -> Vec<(i32, String)> {
        let main = sess("postgres");
        let mut out = Vec::with_capacity(total_rows as usize);
        for id in 1..=total_rows {
            let val = query_single_text(
                &c.engine,
                &main,
                &format!("SELECT val FROM docs WHERE id={id}"),
            )
            .await;
            out.push((id, val));
        }
        let extra = c
            .engine
            .execute_statement(
                &main,
                &format!("SELECT id FROM docs WHERE id > {total_rows}"),
                &[],
            )
            .await
            .unwrap();
        assert!(extra.rows.is_empty());
        out
    }

    #[tokio::test]
    async fn restore_keeps_first_unconsumed_row_across_byte_budget_boundary() {
        // Fit 3 rows per page under `max_query_bytes`, so row 4 (with pre- and
        // post-base history) trips the byte budget well below `MERGE_PAGE_ROWS`.
        let config = RdbConfig {
            max_query_bytes: 900,
            ..RdbConfig::default()
        };
        let (total, boundary, pad_len) = (5, 4, 220);

        // Uninterrupted byte-budget restore.
        let (c, fx, _) =
            run_uninterrupted_restore(Some(config.clone()), total, boundary, pad_len).await;
        assert_eq!(read_docs_by_id(&c, total).await, fx.expected);

        // Stop after page 1, reopen with the same byte budget, and resume.
        let (c, fx, _) =
            run_interrupted_restore(Some(config), total, boundary, pad_len, false, 2).await;
        let (c, _, _) = restart_and_resume_restore(c, &fx, total);
        assert_eq!(read_docs_by_id(&c, total).await, fx.expected);
    }

    #[tokio::test]
    async fn restore_unique_index_and_safety_cut_across_page_boundary() {
        let total = RdbBranchAdapter::MERGE_PAGE_ROWS as i32 + 2;
        let boundary = RdbBranchAdapter::MERGE_PAGE_ROWS as i32 + 1;
        let main = sess("postgres");

        // 1. Unique-index Release + Claim phases across page boundary with stop + reopen.
        let (c, fx, _) = run_interrupted_restore(None, total, boundary, 8, true, 2).await;
        let (c, _, _) = restart_and_resume_restore(c, &fx, total);
        assert_eq!(read_docs_with_codes(&c).await, fx.expected_codes);
        // Verify unique index lookup on the boundary row returns the restored row.
        assert_eq!(
            query_single_text(
                &c.engine,
                &main,
                &format!("SELECT val FROM docs WHERE code='cbase-{boundary:03}'")
            )
            .await,
            format!("base-{boundary:03}-xxxxxxxx")
        );

        // 2. Safety-cut rejection when a row changes after `safety_generation`.
        let c = TestCluster::new();
        let fx = seed_restore_fixture(&c, total, boundary, 8, false).await;
        sql(
            &c,
            "postgres",
            &format!("UPDATE docs SET val='post-safety' WHERE id={boundary}"),
        )
        .await;
        let err = run_restore(&c, &fx).unwrap_err();
        assert!(
            err.to_string().contains("SQL row changed after safety cut"),
            "unexpected error: {err}"
        );
        assert_eq!(
            query_single_text(
                &c.engine,
                &main,
                &format!("SELECT val FROM docs WHERE id={boundary}")
            )
            .await,
            "post-safety"
        );
    }
}
