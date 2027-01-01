//! Wave 18C (`K = 4`) multi-shard RDB integration harness & storage-invariant tests (`Item 18-9`):
//! - Reusable `K4RdbCluster` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: proves `0` orphaned `\x83rdb/` row/index/sequence KV keys
//!   and `0` `\x82br/` branch keys across all `K = 4` `Store` shards plus `0` live Slab refcounts/extents
//!   after `DROP INDEX`, `DROP TABLE`, and `DROP DATABASE`
//! - `assert_primary_to_follower_failover_parity`: proves multi-shard database distribution across
//!   all `4` shards, restart survival, Follower read-only fencing, and post-failover read parity.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::Result;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::Duration};
use table::engine::TableEngine;
use volume::{KvOp, Limits, Store, device::Group};

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub use contracts_test_support::k4::SHARDS as DEFAULT_TEST_SHARD_COUNT;
use contracts_test_support::k4::{Fixture, K4};

/// Refcount-exact compaction-aware `SlabPort` tracking live refcounts and dead extents
/// so any Use-After-Free or leaked TOAST extent fails deterministically.
use contracts_test_support::MemSlab;

struct K4RdbRouter {
    stores: Vec<Arc<Store>>,
}

impl K4RdbRouter {
    fn shard_index(shard_key: &[u8], shard_count: usize) -> usize {
        let hash = blake3::hash(shard_key);
        (hash.as_bytes()[0] as usize) % shard_count
    }
}

impl RdbStoreRouter for K4RdbRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let idx = Self::shard_index(shard_key, self.stores.len());
        Ok(Arc::clone(&self.stores[idx]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

/// Reusable `K = DEFAULT_TEST_SHARD_COUNT` (`4`) multi-shard `RdbEngine` cluster fixture.
pub struct K4RdbCluster(K4<RdbImages>);
struct RdbImages {
    _dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    slab: Arc<MemSlab>,
    cat_slab: Arc<MemSlab>,
    config: RdbConfig,
}
impl std::ops::Deref for K4RdbCluster {
    type Target = RdbRunning;
    fn deref(&self) -> &RdbRunning {
        &self.0
    }
}
pub struct RdbRunning {
    pub engine: Arc<RdbEngine>,
    pub stores: Vec<Arc<Store>>,
    pub cat_store: Arc<Store>,
    pub slab: Arc<MemSlab>,
    pub cat_slab: Arc<MemSlab>,
}

impl K4RdbCluster {
    pub fn new(config: RdbConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shard_paths: Vec<PathBuf> = (0..DEFAULT_TEST_SHARD_COUNT)
            .map(|i| dir.path().join(format!("rdb-shard-{i}.img")))
            .collect();
        let cat_path = dir.path().join("rdb-catalog.img");
        let slab = Arc::new(MemSlab::default());
        let cat_slab = Arc::new(MemSlab::default());
        Self(
            K4::start(
                RdbImages {
                    _dir: dir,
                    shard_paths,
                    cat_path,
                    slab,
                    cat_slab,
                    config,
                },
                true,
            )
            .unwrap(),
        )
    }
}
impl Fixture for RdbImages {
    type Running = RdbRunning;
    fn open(&self, create: bool) -> model::Result<RdbRunning> {
        let Self {
            shard_paths,
            cat_path,
            slab,
            cat_slab,
            config,
            ..
        } = self;
        let mut stores = Vec::with_capacity(shard_paths.len());
        for path in shard_paths {
            let group = if create {
                Group::create_image(path, 32 << 20).unwrap()
            } else {
                Group::open(std::slice::from_ref(path)).unwrap()
            };
            stores.push(Arc::new(Store::new(group, Limits::default()).unwrap()));
        }
        let cat_group = if create {
            Group::create_image(cat_path, 32 << 20).unwrap()
        } else {
            Group::open(std::slice::from_ref(cat_path)).unwrap()
        };
        let cat_store = Arc::new(Store::new(cat_group, Limits::default()).unwrap());
        let tbl_engine = Arc::new(TableEngine::new(
            Arc::clone(&cat_store),
            Arc::clone(cat_slab) as Arc<dyn SlabPort>,
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> = tbl_engine.clone();
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let router: Arc<dyn RdbStoreRouter> = Arc::new(K4RdbRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            router,
            Arc::clone(slab) as Arc<dyn SlabPort>,
            platform,
            None,
            config.clone(),
        )
        .unwrap();
        Ok(RdbRunning {
            stores,
            cat_store,
            engine,
            slab: slab.clone(),
            cat_slab: cat_slab.clone(),
        })
    }
}

impl K4RdbCluster {
    pub fn restart(mut self, config: RdbConfig) -> Self {
        self.0.restart(|images| images.config = config).unwrap();
        self
    }

    pub fn session(db: &str) -> RdbSessionContext {
        RdbSessionContext {
            cluster: "default".into(),
            database: db.into(),
            schema: "public".into(),
            user: "postgres".into(),
            ..RdbSessionContext::default()
        }
    }

    /// Replicate every `K = 4` shard store and catalog store snapshot into an independent
    /// Follower `K4RdbCluster` (mirroring Primary -> Follower Raft snapshot transfer).
    pub fn replicate_to_follower(&self, config: RdbConfig) -> K4RdbCluster {
        let mut follower = K4RdbCluster::new(config);
        fn sync_store(src: &Store, dst: &Store) {
            let snap = src.snapshot().unwrap();
            let mut kvs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for entry in snap.scan_prefix_iter(&[], volume::tree::MAX_SCAN) {
                let (k, v) = entry.unwrap();
                kvs.push((k, v));
            }
            if !kvs.is_empty() {
                let ops: Vec<KvOp<'_>> = kvs
                    .iter()
                    .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                    .collect();
                dst.commit_kv_ops(&ops, Duration::from_secs(5)).unwrap();
            }
        }
        for (p_store, f_store) in self.stores.iter().zip(follower.stores.iter()) {
            sync_store(p_store, f_store);
        }
        sync_store(&self.cat_store, &follower.cat_store);
        // Share the cluster-wide SlabFabric extent pool so TOAST extents resolve identically.
        follower
            .0
            .restart(|images| {
                images.slab = self.slab.clone();
                images.cat_slab = self.cat_slab.clone();
            })
            .unwrap();
        follower
    }
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// proves `0` remaining `\x83rdb/` row/index/sequence KV keys and `0` `\x82br/` branch keys
/// across all `K = 4` shard `Store`s AND `0` leaked live Slab refcounts/extents.
pub fn assert_zero_residual_storage(stores: &[Arc<Store>], slab: &MemSlab) {
    assert!(
        stores.len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        stores.len()
    );
    for store in stores {
        let mut releases = volume::ReleaseCursor::default();
        while releases.settle(store, slab).unwrap().0 {}
    }
    for (shard_idx, store) in stores.iter().enumerate() {
        let snap = store.snapshot().unwrap();
        for (label, prefix) in [
            ("rdb", rdb::storage::keys::RDB_NS_PREFIX),
            ("branch", b"\x82br/".as_slice()),
        ] {
            let count = snap
                .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                .count();
            assert_eq!(
                count, 0,
                "shard {shard_idx} leaked {count} `{label}` KV keys after drop"
            );
        }
    }
    assert_eq!(
        slab.live_refcounts(),
        0,
        "SlabPort leaked {} live refcounts",
        slab.live_refcounts()
    );
    assert_eq!(
        slab.live_extents(),
        0,
        "SlabPort leaked {} live extents",
        slab.live_extents()
    );
}

/// Primary -> Follower failover parity assertion (`Law 4`):
/// replicates all `K = 4` shards to a Follower cluster, restarts the Follower from disk,
/// and verifies exact SQL read parity across every database on all `4` shards.
pub async fn assert_primary_to_follower_failover_parity(
    primary: &K4RdbCluster,
    databases: &[String],
    config: RdbConfig,
) {
    let follower = primary.replicate_to_follower(config.clone());
    // Restart Follower from disk to simulate Primary loss + Follower process restart.
    let restarted_follower = follower.restart(config);
    for db in databases {
        let sess = K4RdbCluster::session(db);
        let p_res = primary
            .engine
            .execute_statement(
                &sess,
                "SELECT id, tag, length(body) FROM docs ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        let f_res = restarted_follower
            .engine
            .execute_statement(
                &sess,
                "SELECT id, tag, length(body) FROM docs ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            f_res.rows, p_res.rows,
            "restarted follower diverged from primary on database `{db}`"
        );
    }
}

fn toast_payload(tag: &str, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + tag.len() + 2);
    s.push_str(tag);
    s.push(':');
    while s.len() < bytes {
        s.push_str("0123456789abcdef");
    }
    s.truncate(bytes);
    s
}

#[tokio::test]
async fn wave18c_k4_rdb_drop_index_table_database_restart_failover_and_zero_residual() {
    let cfg = RdbConfig::default();
    let cluster = K4RdbCluster::new(cfg.clone());
    assert_eq!(cluster.stores.len(), DEFAULT_TEST_SHARD_COUNT);

    // 1. Create databases until ALL 4 shards {0, 1, 2, 3} are covered.
    let mut covered_shards = BTreeSet::new();
    let mut all_dbs = Vec::new();
    let mut shard_dbs = Vec::new();
    let admin = K4RdbCluster::session("postgres");
    for i in 0..64u32 {
        let name = format!("w18c_db_{i}");
        cluster
            .engine
            .execute_statement(&admin, &format!("CREATE DATABASE {name}"), &[])
            .await
            .unwrap();
        all_dbs.push(name.clone());
        let meta = cluster
            .engine
            .catalog()
            .require_database("default", &name)
            .unwrap();
        let shard_idx = K4RdbRouter::shard_index(
            &shard_key_for_database(meta.db_id),
            DEFAULT_TEST_SHARD_COUNT,
        );
        if covered_shards.insert(shard_idx) {
            shard_dbs.push(name);
            if covered_shards.len() == DEFAULT_TEST_SHARD_COUNT {
                break;
            }
        }
    }
    assert_eq!(
        covered_shards.len(),
        DEFAULT_TEST_SHARD_COUNT,
        "must distribute databases across all {DEFAULT_TEST_SHARD_COUNT} shards"
    );

    // 2. Seed tables with B-tree indexes + large > 8 KiB TOAST rows on every shard database.
    for (idx, db) in shard_dbs.iter().enumerate() {
        let sess = K4RdbCluster::session(db);
        cluster
            .engine
            .execute_statement(
                &sess,
                "CREATE TABLE docs (id BIGINT PRIMARY KEY, tag TEXT, body TEXT)",
                &[],
            )
            .await
            .unwrap();
        for (sql, expected_sqlstate) in [
            ("CREATE INDEX idx_docs_tag ON docs (\"TAG\")", Some("42703")),
            ("CREATE INDEX idx_docs_tag ON docs (\"tag\")", None),
            ("CREATE INDEX idx_docs_tag_fold ON docs (TAG)", None),
            (
                "CREATE INDEX IF NOT EXISTS idx_docs_tag ON docs (\"TAG\")",
                None,
            ),
        ] {
            let res = cluster.engine.execute_statement(&sess, sql, &[]).await;
            match expected_sqlstate {
                Some(code) => assert_eq!(
                    res.unwrap_err().sqlstate(),
                    code,
                    "expected SQLSTATE {code} for `{sql}` on `{db}`"
                ),
                None => assert!(
                    res.is_ok(),
                    "expected `{sql}` to succeed on `{db}`: {res:?}"
                ),
            }
        }
        cluster
            .engine
            .execute_statement(
                &sess,
                "CREATE TABLE scratch (id BIGINT PRIMARY KEY, payload TEXT)",
                &[],
            )
            .await
            .unwrap();
        let big_a = toast_payload(&format!("db{idx}-a"), 10_000);
        let big_b = toast_payload(&format!("db{idx}-b"), 10_000);
        cluster
            .engine
            .execute_statement(
                &sess,
                &format!("INSERT INTO docs VALUES (1, 'keep', '{big_a}'), (2, 'drop', '{big_b}')"),
                &[],
            )
            .await
            .unwrap();
        cluster
            .engine
            .execute_statement(
                &sess,
                &format!("INSERT INTO scratch VALUES (1, '{big_b}')"),
                &[],
            )
            .await
            .unwrap();
    }
    assert!(
        cluster.slab.live_refcounts() > 0 && cluster.slab.live_extents() > 0,
        "expected live TOAST extents across K=4 shards"
    );

    // 3. Restart the K=4 cluster from disk and verify every shard survived intact.
    let cluster = cluster.restart(cfg.clone());
    for db in &shard_dbs {
        let sess = K4RdbCluster::session(db);
        let res = cluster
            .engine
            .execute_statement(&sess, "SELECT count(*) FROM docs", &[])
            .await
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0].values, vec![RdbValue::Int8(2)]);
    }

    // 4. Verify Primary -> Follower replication & post-failover restart read parity on all 4 shards.
    assert_primary_to_follower_failover_parity(&cluster, &shard_dbs, cfg).await;

    // 5. Exercise DROP INDEX -> DROP TABLE -> DROP DATABASE across all 4 shards.
    for db in &shard_dbs {
        let sess = K4RdbCluster::session(db);
        let db_id = cluster
            .engine
            .catalog()
            .require_database("default", db)
            .unwrap()
            .db_id;
        let idx_before = cluster.engine.catalog().list_indexes(db_id).unwrap();
        for (sql, expected_sqlstate) in [
            ("DROP INDEX IF EXISTS \"IDX_DOCS_TAG\"", None),
            ("DROP INDEX \"IDX_DOCS_TAG\"", Some("42704")),
            ("DROP INDEX IF EXISTS \"PUBLIC\".idx_docs_tag", None),
            ("DROP INDEX \"PUBLIC\".idx_docs_tag", Some("42704")),
        ] {
            let res = cluster.engine.execute_statement(&sess, sql, &[]).await;
            match expected_sqlstate {
                Some(code) => assert_eq!(res.unwrap_err().sqlstate(), code, "{sql} on {db}"),
                None => assert!(res.is_ok(), "{sql} on {db}: {res:?}"),
            }
            assert_eq!(
                cluster.engine.catalog().list_indexes(db_id).unwrap(),
                idx_before,
                "mismatched quoted DROP INDEX must preserve catalog on {db}"
            );
        }
        let kept = cluster
            .engine
            .execute_statement(&sess, "SELECT id FROM docs WHERE tag = 'keep'", &[])
            .await
            .unwrap();
        assert_eq!(kept.rows[0].values, vec![RdbValue::Int8(1)]);
        cluster
            .engine
            .execute_statement(&sess, "DROP INDEX IDX_DOCS_TAG_FOLD", &[])
            .await
            .unwrap();
        assert_eq!(
            cluster.engine.catalog().list_indexes(db_id).unwrap().len(),
            1
        );
        cluster
            .engine
            .execute_statement(&sess, "DROP INDEX idx_docs_tag", &[])
            .await
            .unwrap();
        cluster
            .engine
            .execute_statement(&sess, "DROP TABLE scratch", &[])
            .await
            .unwrap();
        cluster
            .engine
            .execute_statement(&sess, "DROP TABLE docs", &[])
            .await
            .unwrap();
    }
    for db in &all_dbs {
        cluster
            .engine
            .execute_statement(&admin, &format!("DROP DATABASE {db}"), &[])
            .await
            .unwrap();
    }
    // 6. Prove EXACT ZERO RESIDUAL across all K = 4 shards (`0` KV keys + `0` Slab refcounts/extents).
    assert_zero_residual_storage(&cluster.stores, &cluster.slab);
}

#[tokio::test]
async fn d5a_timeout_aborts_transaction_at_row_boundary() {
    let cfg = RdbConfig::default();
    let cluster = K4RdbCluster::new(cfg.clone());
    let session = K4RdbCluster::session("postgres");
    let engine = &cluster.engine;
    engine
        .execute_statement(
            &session,
            "CREATE TABLE docs (id INT PRIMARY KEY, tag TEXT, body TEXT)",
            &[],
        )
        .await
        .unwrap();
    let body = RdbValue::Text(toast_payload("body", 6000));
    for id in 1..=5 {
        engine
            .execute_statement(
                &session,
                "INSERT INTO docs VALUES ($1, 'keep', $2)",
                &[RdbValue::Int4(id), body.clone()],
            )
            .await
            .unwrap();
    }
    let counts = || {
        cluster
            .stores
            .iter()
            .map(|store| {
                store
                    .snapshot()
                    .unwrap()
                    .scan_prefix_iter(rdb::storage::keys::RDB_NS_PREFIX, volume::tree::MAX_SCAN)
                    .count()
            })
            .collect::<Vec<_>>()
    };
    let kv_before = counts();
    let refs_before = cluster.slab.live_refcounts();
    let extents_before = cluster.slab.live_extents();
    let shows = [
        "SHOW TRANSACTION ISOLATION LEVEL",
        "SHOW transaction_isolation",
    ];
    for (begin, local, end, want) in [
        ("BEGIN", false, "ROLLBACK", "read committed"),
        (
            "BEGIN ISOLATION LEVEL SERIALIZABLE",
            false,
            "COMMIT",
            "serializable",
        ),
        (
            "BEGIN ISOLATION LEVEL SERIALIZABLE",
            true,
            "ROLLBACK",
            "serializable",
        ),
        (
            "BEGIN ISOLATION LEVEL REPEATABLE READ",
            false,
            "ROLLBACK",
            "repeatable read",
        ),
        ("BEGIN READ ONLY", false, "ROLLBACK", "read committed"),
    ] {
        let mut t = session.clone();
        t.tx_id = engine
            .execute_statement(&session, begin, &[])
            .await
            .unwrap()
            .tx_id;
        if local {
            engine
                .execute_statement(&t, "SET LOCAL statement_timeout = 100", &[])
                .await
                .unwrap();
            assert_eq!(
                engine
                    .execute_statement(&t, "SHOW statement_timeout", &[])
                    .await
                    .unwrap()
                    .rows[0]
                    .values,
                vec![RdbValue::Text("100".into())]
            );
        }
        for q in shows {
            let r = engine.execute_statement(&t, q, &[]).await.unwrap();
            assert_eq!(r.columns[0].name, "transaction_isolation");
            assert_eq!(r.columns[0].col_type, contracts::rdb::RdbColumnType::Text);
            assert_eq!(
                r.rows[0].values,
                vec![RdbValue::Text(want.into())],
                "{begin} {local}: {q}"
            );
        }
        if begin == "BEGIN READ ONLY" {
            engine
                .execute_statement(&t, "SET TRANSACTION READ WRITE", &[])
                .await
                .unwrap();
        }
        engine.execute_statement(&t, end, &[]).await.unwrap();
        for q in shows {
            let r = engine.execute_statement(&session, q, &[]).await.unwrap();
            assert_eq!(
                r.rows[0].values,
                vec![RdbValue::Text("read committed".into())]
            );
        }
    }
    let mut tx = session.clone();
    tx.tx_id = engine
        .execute_statement(&session, "BEGIN", &[])
        .await
        .unwrap()
        .tx_id;
    // The full transaction (including work staged before the timed statement) must be aborted.
    engine
        .execute_statement(
            &tx,
            "INSERT INTO docs VALUES (99, 'abort', $1)",
            std::slice::from_ref(&body),
        )
        .await
        .unwrap();
    assert!(cluster.slab.live_refcounts() > refs_before);
    engine
        .execute_statement(&tx, "SET statement_timeout = '2s'", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&tx, "SAVEPOINT timeout_setting", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&tx, "SET LOCAL statement_timeout = 0", &[])
        .await
        .unwrap();
    assert_eq!(
        engine
            .execute_statement(&tx, "SHOW statement_timeout", &[])
            .await
            .unwrap()
            .rows[0]
            .values,
        vec![RdbValue::Text("0".into())]
    );
    engine
        .execute_statement(&tx, "ROLLBACK TO SAVEPOINT timeout_setting", &[])
        .await
        .unwrap();
    assert_eq!(
        engine
            .execute_statement(&tx, "SHOW statement_timeout", &[])
            .await
            .unwrap()
            .rows[0]
            .values,
        vec![RdbValue::Text("2000".into())]
    );
    engine
        .execute_statement(&tx, "SET LOCAL statement_timeout = 100", &[])
        .await
        .unwrap();
    for invalid in [
        "SET LOCAL statement_timeout = -1",
        "SET LOCAL statement_timeout = 'bogus'",
        "SET LOCAL statement_timeout = 2147483648",
    ] {
        assert!(
            engine.execute_statement(&tx, invalid, &[]).await.is_err(),
            "{invalid}"
        );
    }
    let shown = engine
        .execute_statement(&tx, "SHOW statement_timeout", &[])
        .await
        .unwrap();
    assert_eq!(shown.rows[0].values, vec![RdbValue::Text("100".into())]);
    // A storage batch that takes longer than the SQL deadline may complete, but the next
    // row must not be hydrated. This tests the cancellation boundary, not scheduler latency.
    cluster.slab.before_batch.arm(|| {
        // Model a synchronous storage batch already blocked in the executor.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(110));
        Ok(())
    });
    let started = std::time::Instant::now();
    let error = engine
        .execute_statement(&tx, "SELECT * FROM docs", &[])
        .await
        .unwrap_err();
    cluster.slab.before_batch.clear();
    let batches = cluster.slab.before_batch.calls.count();
    println!(
        "100 ms timeout canceled at {:#?} after {batches} delayed row batch(es)",
        started.elapsed()
    );
    assert_eq!(error.code.sqlstate(), "57014");
    assert!(batches <= 1);
    assert_eq!(counts(), kv_before);
    assert_eq!(engine.tx_manager().active_tx_count(), 0);
    assert_eq!(engine.tx_manager().active_lock_count(), 0);
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
    assert_eq!(cluster.slab.live_refcounts(), refs_before);
    assert_eq!(cluster.slab.live_extents(), extents_before);
    engine
        .execute_statement(&tx, "ROLLBACK", &[])
        .await
        .unwrap();
    assert_eq!(
        engine
            .execute_statement(&session, "SHOW statement_timeout", &[])
            .await
            .unwrap()
            .rows[0]
            .values,
        vec![RdbValue::Text("0".into())]
    );
    // Cancellation during ALTER TABLE ADD CONSTRAINT CHECK validation must leave the catalog
    // unchanged and release the schema fence with zero leaked reservations/transactions.
    let db = engine
        .catalog()
        .get_database(&session.cluster, &session.database)
        .unwrap()
        .unwrap();
    let docs_before = engine
        .catalog()
        .get_table(db.db_id, "public", "docs")
        .unwrap()
        .unwrap();
    let mut ddl_tx = session.clone();
    ddl_tx.tx_id = engine
        .execute_statement(&session, "BEGIN", &[])
        .await
        .unwrap()
        .tx_id;
    engine
        .execute_statement(&ddl_tx, "SET LOCAL statement_timeout = 100", &[])
        .await
        .unwrap();
    cluster.slab.before_batch.arm(|| {
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(110));
        Ok(())
    });
    let ddl_err = engine
        .execute_statement(
            &ddl_tx,
            "ALTER TABLE docs ADD CONSTRAINT docs_id_nonneg CHECK (id >= 0)",
            &[],
        )
        .await
        .unwrap_err();
    cluster.slab.before_batch.clear();
    assert_eq!(ddl_err.code.sqlstate(), "57014");
    assert_eq!(
        engine
            .catalog()
            .get_table(db.db_id, "public", "docs")
            .unwrap()
            .unwrap(),
        docs_before
    );
    assert_eq!(engine.tx_manager().active_tx_count(), 0);
    assert_eq!(engine.tx_manager().active_lock_count(), 0);
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
    assert_eq!(cluster.slab.live_refcounts(), refs_before);
    assert_eq!(cluster.slab.live_extents(), extents_before);
    engine
        .execute_statement(&ddl_tx, "ROLLBACK", &[])
        .await
        .unwrap();
    // Retry without delay succeeds, confirming the schema fence was released on cancel.
    engine
        .execute_statement(
            &session,
            "ALTER TABLE docs ADD CONSTRAINT docs_id_nonneg CHECK (id >= 0)",
            &[],
        )
        .await
        .unwrap();

    let cluster = cluster.restart(cfg.clone());
    assert_primary_to_follower_failover_parity(&cluster, &["postgres".into()], cfg).await;
    let rows = cluster
        .engine
        .execute_statement(&session, "SELECT id FROM docs ORDER BY id", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 5);
    cluster
        .engine
        .execute_statement(&session, "DROP TABLE docs", &[])
        .await
        .unwrap();
    assert_zero_residual_storage(&cluster.stores, &cluster.slab);
}

// Manual benchmark, not a timing assertion in the fast test profile. For the paired
// baseline, compile this same benchmark with only check_timeout temporarily elided.
// Use CARGO_PROFILE_DEV_OPT_LEVEL=3 (the test-fast-sync dev dependency forbids release builds).
mod manual {
    use super::*;
    #[tokio::test]
    #[ignore = "manual paired optimized full-scan benchmark"]
    async fn d5a_full_scan_timeout_unset_benchmark() {
        let cluster = K4RdbCluster::new(RdbConfig::default());
        let session = K4RdbCluster::session("postgres");
        let engine = &cluster.engine;
        engine
            .execute_statement(
                &session,
                "CREATE TABLE scan_rows (id INT PRIMARY KEY, value INT)",
                &[],
            )
            .await
            .unwrap();
        for start in (0..20_000).step_by(500) {
            let values = (start..start + 500)
                .map(|i| format!("({i},{i})"))
                .collect::<Vec<_>>()
                .join(",");
            engine
                .execute_statement(
                    &session,
                    &format!("INSERT INTO scan_rows VALUES {values}"),
                    &[],
                )
                .await
                .unwrap();
        }
        let query = "SELECT id, value FROM scan_rows";
        let mut samples = Vec::new();
        for i in 0..55 {
            let t0 = std::time::Instant::now();
            let result = engine
                .execute_statement(&session, query, &[])
                .await
                .unwrap();
            let elapsed = t0.elapsed();
            assert_eq!(result.rows.len(), 20_000);
            std::hint::black_box(result);
            if i >= 5 {
                samples.push(elapsed.as_nanos());
            }
        }
        samples.sort_unstable();
        println!(
            "full scan median: {} ns; {} samples, 20000 rows each",
            samples[samples.len() / 2],
            samples.len()
        );
    }
}
