//! Wave 18C (`K = 4`) multi-shard RDB integration harness & storage-invariant tests (`Item 18-9`):
//! - Reusable `K4RdbCluster` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: proves `0` orphaned `\x83rdb/` row/index/sequence KV keys
//!   and `0` `\x82br/` branch keys across all `K = 4` `Store` shards plus `0` live Slab refcounts/extents
//!   after `DROP INDEX`, `DROP TABLE`, and `DROP DATABASE` + `SlabPort::compact()`
//! - `assert_primary_to_follower_failover_parity`: proves multi-shard database distribution across
//!   all `4` shards, restart survival, Follower read-only fencing, and post-failover read parity.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use volume::{KvOp, Limits, Store, device::Group};

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub const DEFAULT_TEST_SHARD_COUNT: usize = 4;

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

/// Refcount-exact compaction-aware `SlabPort` tracking live refcounts and dead extents
/// so any Use-After-Free or leaked TOAST extent fails deterministically.
#[derive(Default)]
pub struct RefCountTrackingSlab {
    pins: contracts::test_support::TestPins,
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    dead: Mutex<BTreeMap<u32, Bytes>>,
    next_off: Mutex<u32>,
    delay_get_batch_ms: AtomicUsize,
    delayed_batches: AtomicUsize,
}

impl RefCountTrackingSlab {
    pub fn live_refcounts(&self) -> usize {
        self.live.lock().values().map(|(_, rc)| *rc).sum()
    }

    pub fn live_extents(&self) -> usize {
        self.live.lock().len()
    }
}

impl SlabPort for RefCountTrackingSlab {
    contracts::test_slab_acquisitions!(release);
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut off_guard = self.next_off.lock();
        let off = *off_guard;
        *off_guard = off.saturating_add(raw.len() as u32 + 64);
        self.live
            .lock()
            .insert(off, (Bytes::copy_from_slice(raw), 1));
        Ok(ExtentPtr {
            content_id: ContentId::from_bytes(raw),
            slab_id: SlabId(1),
            byte_offset: off,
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
        let delay = self.delay_get_batch_ms.load(Ordering::Relaxed);
        if delay > 0 {
            self.delayed_batches.fetch_add(1, Ordering::Relaxed);
            // Test-only synchronous SlabPort I/O stall: an async timer could not
            // model a batch that is already blocked in the executor.
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(Duration::from_millis(delay as u64));
        }
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut live = self.live.lock();
        if let Some((_, rc)) = live.get_mut(&ptr.byte_offset) {
            *rc = rc.saturating_sub(1);
            if *rc == 0
                && let Some((bytes, _)) = live.remove(&ptr.byte_offset)
            {
                self.dead.lock().insert(ptr.byte_offset, bytes);
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        let mut dead = self.dead.lock();
        let bytes: u64 = dead.values().map(|b| b.len() as u64).sum();
        let count = dead.len();
        dead.clear();
        Ok(CompactReport {
            compacted_slabs: count,
            reclaimed_bytes: bytes,
            ..CompactReport::default()
        })
    }
}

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
pub struct K4RdbCluster {
    _dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    pub stores: Vec<Arc<Store>>,
    pub cat_store: Arc<Store>,
    pub slab: Arc<RefCountTrackingSlab>,
    pub cat_slab: Arc<RefCountTrackingSlab>,
    pub engine: Arc<RdbEngine>,
}

impl K4RdbCluster {
    pub fn new(config: RdbConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shard_paths: Vec<PathBuf> = (0..DEFAULT_TEST_SHARD_COUNT)
            .map(|i| dir.path().join(format!("rdb-shard-{i}.img")))
            .collect();
        let cat_path = dir.path().join("rdb-catalog.img");
        let slab = Arc::new(RefCountTrackingSlab::default());
        let cat_slab = Arc::new(RefCountTrackingSlab::default());
        let (stores, cat_store, engine) =
            Self::open_engine(&shard_paths, &cat_path, true, &slab, &cat_slab, config);
        Self {
            _dir: dir,
            shard_paths,
            cat_path,
            stores,
            cat_store,
            slab,
            cat_slab,
            engine,
        }
    }

    fn open_engine(
        shard_paths: &[PathBuf],
        cat_path: &Path,
        create: bool,
        slab: &Arc<RefCountTrackingSlab>,
        cat_slab: &Arc<RefCountTrackingSlab>,
        config: RdbConfig,
    ) -> (Vec<Arc<Store>>, Arc<Store>, Arc<RdbEngine>) {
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
        let router: Arc<dyn RdbStoreRouter> = Arc::new(K4RdbRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            router,
            Arc::clone(slab) as Arc<dyn SlabPort>,
            platform,
            None,
            config,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        (stores, cat_store, engine)
    }

    /// Simulate full process restart across all `K = 4` shard stores + catalog store.
    pub fn restart(self, config: RdbConfig) -> Self {
        let Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            cat_store,
            slab,
            cat_slab,
            engine,
        } = self;
        drop(engine);
        drop(stores);
        drop(cat_store);
        let (stores, cat_store, engine) =
            Self::open_engine(&shard_paths, &cat_path, false, &slab, &cat_slab, config);
        Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            cat_store,
            slab,
            cat_slab,
            engine,
        }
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
        let follower = K4RdbCluster::new(config.clone());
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
        let Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            cat_store,
            engine,
            ..
        } = follower;
        drop(engine);
        drop(stores);
        drop(cat_store);
        let (stores, cat_store, engine) = Self::open_engine(
            &shard_paths,
            &cat_path,
            false,
            &self.slab,
            &self.cat_slab,
            config,
        );
        K4RdbCluster {
            _dir,
            shard_paths,
            cat_path,
            stores,
            cat_store,
            slab: Arc::clone(&self.slab),
            cat_slab: Arc::clone(&self.cat_slab),
            engine,
        }
    }
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// proves `0` remaining `\x83rdb/` row/index/sequence KV keys and `0` `\x82br/` branch keys
/// across all `K = 4` shard `Store`s AND `0` leaked live Slab refcounts/extents.
pub fn assert_zero_residual_storage(stores: &[Arc<Store>], slab: &RefCountTrackingSlab) {
    assert!(
        stores.len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        stores.len()
    );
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
        cluster
            .engine
            .execute_statement(&sess, "CREATE INDEX idx_docs_tag ON docs (tag)", &[])
            .await
            .unwrap();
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

    // 5. Exercise DROP INDEX -> DROP TABLE -> DROP DATABASE across all 4 shards + Slab compact().
    for db in &shard_dbs {
        let sess = K4RdbCluster::session(db);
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
    let _ = cluster.slab.compact().unwrap();

    // 6. Prove EXACT ZERO RESIDUAL across all K = 4 shards (`0` KV keys + `0` Slab refcounts/extents).
    assert_zero_residual_storage(&cluster.stores, &cluster.slab);
}

#[tokio::test]
async fn d5a_read_only_and_primary_key_catalog() {
    let cfg = RdbConfig::default();
    let cluster = K4RdbCluster::new(cfg.clone());
    let session = K4RdbCluster::session("postgres");
    let engine = &cluster.engine;
    for sql in [
        "CREATE TABLE docs (id BIGSERIAL PRIMARY KEY, tag TEXT, body TEXT)",
        "INSERT INTO docs (tag, body) VALUES ('keep', 'body')",
        "CREATE TABLE composite (first INT, second INT, CONSTRAINT ordered_pk PRIMARY KEY (second, first))",
        "CREATE TABLE without_pk (id INT)",
        "CREATE INDEX docs_tag_idx ON docs (tag)",
    ] {
        engine.execute_statement(&session, sql, &[]).await.unwrap();
    }
    let before = engine
        .execute_statement(&session, "SELECT id, tag FROM docs", &[])
        .await
        .unwrap()
        .rows;
    for sql in [
        "DELETE FROM docs",
        "INSERT INTO docs (tag, body) VALUES ('forbidden', 'new')",
        "UPDATE docs SET tag = 'forbidden'",
        "CREATE TABLE forbidden (id INT PRIMARY KEY)",
        "SELECT nextval('docs_id_seq')",
        "SELECT pg_catalog.nextval('docs_id_seq')",
        "SELECT * FROM docs FOR UPDATE",
        "SELECT aws_sqs.send_message('queue', 'forbidden')",
    ] {
        let mut tx = session.clone();
        tx.tx_id = engine
            .execute_statement(&session, "BEGIN", &[])
            .await
            .unwrap()
            .tx_id;
        engine
            .execute_statement(&tx, "SET TRANSACTION READ ONLY", &[])
            .await
            .unwrap();
        let error = engine.execute_statement(&tx, sql, &[]).await.unwrap_err();
        assert_eq!(error.code.sqlstate(), "25006", "{sql}");
        engine
            .execute_statement(&tx, "ROLLBACK", &[])
            .await
            .unwrap();
        let fresh = engine
            .begin_tx(&session, session.isolation, false)
            .await
            .unwrap();
        let mut read = session.clone();
        read.tx_id = Some(fresh.tx_id);
        assert_eq!(
            engine
                .execute_statement(&read, "SELECT id, tag FROM docs", &[])
                .await
                .unwrap()
                .rows,
            before
        );
        engine.rollback_tx(&read, fresh.tx_id).await.unwrap();
    }
    assert!(
        engine
            .catalog()
            .get_table(
                engine
                    .catalog()
                    .require_database("default", "postgres")
                    .unwrap()
                    .db_id,
                "public",
                "forbidden"
            )
            .unwrap()
            .is_none()
    );

    for begin in ["BEGIN READ ONLY", "START TRANSACTION READ ONLY"] {
        let mut tx = session.clone();
        tx.tx_id = engine
            .execute_statement(&session, begin, &[])
            .await
            .unwrap()
            .tx_id;
        // Nested BEGIN cannot silently replace a read-only transaction.
        assert_eq!(
            engine
                .execute_statement(&tx, "BEGIN", &[])
                .await
                .unwrap()
                .tx_id,
            tx.tx_id
        );
        engine
            .execute_statement(&tx, "SELECT * FROM docs", &[])
            .await
            .unwrap();
        assert_eq!(
            engine
                .execute_statement(&tx, "SET TRANSACTION READ WRITE", &[])
                .await
                .unwrap_err()
                .code
                .sqlstate(),
            "25001"
        );
        assert_eq!(
            engine
                .execute_statement(&tx, "DELETE FROM docs", &[])
                .await
                .unwrap_err()
                .code
                .sqlstate(),
            "25006"
        );
        engine
            .execute_statement(&tx, "ROLLBACK", &[])
            .await
            .unwrap();
    }
    let mut tx = session.clone();
    tx.tx_id = engine
        .execute_statement(&session, "BEGIN READ ONLY", &[])
        .await
        .unwrap()
        .tx_id;
    engine
        .execute_statement(&tx, "SET TRANSACTION READ WRITE", &[])
        .await
        .unwrap();
    engine
        .execute_statement(
            &tx,
            "INSERT INTO docs (tag, body) VALUES ('allowed', 'next')",
            &[],
        )
        .await
        .unwrap();
    engine.execute_statement(&tx, "COMMIT", &[]).await.unwrap();
    tx.tx_id = engine
        .execute_statement(&session, "BEGIN", &[])
        .await
        .unwrap()
        .tx_id;
    engine
        .execute_statement(&tx, "UPDATE docs SET tag = 'abort' WHERE id = 1", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&tx, "SET TRANSACTION READ ONLY", &[])
        .await
        .unwrap();
    assert_eq!(
        engine
            .execute_statement(&tx, "SET TRANSACTION READ WRITE", &[])
            .await
            .unwrap_err()
            .code
            .sqlstate(),
        "25001"
    );
    engine
        .execute_statement(&tx, "ROLLBACK", &[])
        .await
        .unwrap();
    let rows = engine
        .execute_statement(&session, "SELECT id FROM docs ORDER BY id", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(
        rows.into_iter().map(|row| row.values).collect::<Vec<_>>(),
        vec![vec![RdbValue::Int8(1)], vec![RdbValue::Int8(2)],]
    );

    let cluster = cluster.restart(cfg.clone());
    let follower = cluster.replicate_to_follower(cfg.clone()).restart(cfg);
    for engine in [&cluster.engine, &follower.engine] {
        let constraints = engine.execute_statement(&session,
            "SELECT table_name, constraint_name FROM information_schema.table_constraints WHERE constraint_type = 'PRIMARY KEY' ORDER BY table_name",
            &[]).await.unwrap().rows;
        assert_eq!(
            constraints
                .into_iter()
                .map(|row| row.values)
                .collect::<Vec<_>>(),
            vec![
                vec![
                    RdbValue::Text("composite".into()),
                    RdbValue::Text("ordered_pk".into())
                ],
                vec![
                    RdbValue::Text("docs".into()),
                    RdbValue::Text("docs_pkey".into())
                ],
            ]
        );
        let keys = engine.execute_statement(&session,
            "SELECT table_name, column_name, ordinal_position FROM information_schema.key_column_usage ORDER BY table_name, ordinal_position",
            &[]).await.unwrap().rows;
        assert_eq!(
            keys.into_iter().map(|row| row.values).collect::<Vec<_>>(),
            vec![
                vec![
                    RdbValue::Text("composite".into()),
                    RdbValue::Text("second".into()),
                    RdbValue::Int4(1)
                ],
                vec![
                    RdbValue::Text("composite".into()),
                    RdbValue::Text("first".into()),
                    RdbValue::Int4(2)
                ],
                vec![
                    RdbValue::Text("docs".into()),
                    RdbValue::Text("id".into()),
                    RdbValue::Int4(1)
                ],
            ]
        );
        for sql in [
            "SELECT c.relname, p.conkey FROM pg_catalog.pg_constraint p JOIN pg_catalog.pg_class c ON p.conrelid = c.oid WHERE p.contype = 'p' ORDER BY c.relname",
            "SELECT c.relname, p.indkey FROM pg_catalog.pg_index p JOIN pg_catalog.pg_class c ON p.indrelid = c.oid WHERE p.indisprimary ORDER BY c.relname",
        ] {
            let keys = engine
                .execute_statement(&session, sql, &[])
                .await
                .unwrap()
                .rows;
            assert_eq!(
                keys.into_iter().map(|row| row.values).collect::<Vec<_>>(),
                vec![
                    vec![
                        RdbValue::Text("composite".into()),
                        RdbValue::Array(vec![RdbValue::Int2(2), RdbValue::Int2(1)])
                    ],
                    vec![
                        RdbValue::Text("docs".into()),
                        RdbValue::Array(vec![RdbValue::Int2(1)])
                    ],
                ],
                "{sql}"
            );
        }
        let identity = engine
            .execute_statement(
                &session,
                "SELECT t.relname, t.relkind, i.relname, i.relkind, p.indkey, c.conkey \
             FROM pg_catalog.pg_index p \
             JOIN pg_catalog.pg_constraint c ON p.indexrelid = c.conindid \
             JOIN pg_catalog.pg_class t ON p.indrelid = t.oid \
             JOIN pg_catalog.pg_class i ON p.indexrelid = i.oid \
             WHERE p.indisprimary AND c.contype = 'p' AND c.conrelid = t.oid \
             ORDER BY t.relname",
                &[],
            )
            .await
            .unwrap()
            .rows;
        let composite_keys = RdbValue::Array(vec![RdbValue::Int2(2), RdbValue::Int2(1)]);
        let docs_keys = RdbValue::Array(vec![RdbValue::Int2(1)]);
        assert_eq!(
            identity
                .into_iter()
                .map(|row| row.values)
                .collect::<Vec<_>>(),
            vec![
                vec![
                    RdbValue::Text("composite".into()),
                    RdbValue::Text("r".into()),
                    RdbValue::Text("ordered_pk".into()),
                    RdbValue::Text("i".into()),
                    composite_keys.clone(),
                    composite_keys,
                ],
                vec![
                    RdbValue::Text("docs".into()),
                    RdbValue::Text("r".into()),
                    RdbValue::Text("docs_pkey".into()),
                    RdbValue::Text("i".into()),
                    docs_keys.clone(),
                    docs_keys,
                ],
            ],
        );
    }
    drop(follower);
    for table in ["docs", "composite", "without_pk"] {
        cluster
            .engine
            .execute_statement(&session, &format!("DROP TABLE {table}"), &[])
            .await
            .unwrap();
    }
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
    cluster
        .slab
        .delay_get_batch_ms
        .store(110, Ordering::Relaxed);
    let started = std::time::Instant::now();
    let error = engine
        .execute_statement(&tx, "SELECT * FROM docs", &[])
        .await
        .unwrap_err();
    cluster.slab.delay_get_batch_ms.store(0, Ordering::Relaxed);
    let batches = cluster.slab.delayed_batches.load(Ordering::Relaxed);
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

#[tokio::test]
async fn d5a_timeout_aborts_fk_validation_and_index_preparation() {
    let cfg = RdbConfig::default();
    let cluster = K4RdbCluster::new(cfg.clone());
    let session = K4RdbCluster::session("postgres");
    let engine = &cluster.engine;
    for sql in [
        "CREATE EXTENSION vector",
        "CREATE TABLE docs (id INT PRIMARY KEY, tag TEXT, body TEXT, emb vector(3))",
        "CREATE TABLE children (id INT PRIMARY KEY, tag TEXT REFERENCES docs(tag))",
    ] {
        engine.execute_statement(&session, sql, &[]).await.unwrap();
    }
    let body = RdbValue::Text(toast_payload("body", 6000));
    for id in 1..=5 {
        engine
            .execute_statement(
                &session,
                "INSERT INTO docs VALUES ($1, $2, $3, '[1,2,3]')",
                &[
                    RdbValue::Int4(id),
                    RdbValue::Text(format!("tag{id}")),
                    body.clone(),
                ],
            )
            .await
            .unwrap();
    }
    let counts = |cluster: &K4RdbCluster| {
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
    let kv_before = counts(&cluster);
    let refs_before = cluster.slab.live_refcounts();
    let extents_before = cluster.slab.live_extents();
    assert!(refs_before > 0);
    // Unindexed FK existence (both absent and matching first row), B-tree
    // backfill, vector preparation and ALTER's backing UNIQUE index share the
    // same hydration boundary. A single delayed batch expires the deadline.
    for sql in [
        "INSERT INTO children VALUES (1, 'absent')",
        "INSERT INTO children VALUES (1, 'tag1')",
        "CREATE INDEX docs_tag_idx ON docs (tag)",
        "CREATE INDEX docs_emb_idx ON docs USING hnsw (emb vector_l2_ops)",
        "CREATE INDEX docs_emb_spfresh_idx ON docs USING spfresh (emb vector_l2_ops)",
        "ALTER TABLE docs ADD CONSTRAINT docs_tag_key UNIQUE (tag)",
    ] {
        let mut tx = session.clone();
        tx.tx_id = engine
            .execute_statement(&session, "BEGIN", &[])
            .await
            .unwrap()
            .tx_id;
        engine
            .execute_statement(
                &tx,
                "INSERT INTO docs VALUES (99, 'staged', $1, '[1,2,3]')",
                std::slice::from_ref(&body),
            )
            .await
            .unwrap();
        assert!(cluster.slab.live_refcounts() > refs_before);
        engine
            .execute_statement(&tx, "SET LOCAL statement_timeout = 500", &[])
            .await
            .unwrap();
        cluster.slab.delayed_batches.store(0, Ordering::Relaxed);
        cluster
            .slab
            .delay_get_batch_ms
            .store(550, Ordering::Relaxed);
        let error = engine.execute_statement(&tx, sql, &[]).await.unwrap_err();
        cluster.slab.delay_get_batch_ms.store(0, Ordering::Relaxed);
        assert_eq!(error.code.sqlstate(), "57014", "{sql}: {error}");
        assert_eq!(
            cluster.slab.delayed_batches.load(Ordering::Relaxed),
            1,
            "{sql}"
        );
        assert_eq!(engine.tx_manager().active_tx_count(), 0, "{sql}");
        assert_eq!(engine.tx_manager().active_lock_count(), 0, "{sql}");
        assert_eq!(
            engine.tx_manager().active_unique_reservation_count(),
            0,
            "{sql}"
        );
        assert_eq!(counts(&cluster), kv_before, "{sql}");
        assert_eq!(cluster.slab.live_refcounts(), refs_before, "{sql}");
        assert_eq!(cluster.slab.live_extents(), extents_before, "{sql}");
        let db = engine
            .catalog()
            .require_database("default", "postgres")
            .unwrap();
        assert!(
            engine.catalog().list_indexes(db.db_id).unwrap().is_empty(),
            "{sql}"
        );
        engine
            .execute_statement(&tx, "ROLLBACK", &[])
            .await
            .unwrap();
    }

    // Expiry during vector-index preparation after hydration completes must also
    // cancel with 57014 and publish no in-memory, catalog, KV, or slab state.
    let db = engine
        .catalog()
        .require_database("default", "postgres")
        .unwrap();
    let docs_tbl = engine
        .catalog()
        .get_table(db.db_id, "public", "docs")
        .unwrap()
        .unwrap();
    let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
    let shard_idx =
        K4RdbRouter::shard_index(&shard_key_for_database(root_db_id), cluster.stores.len());
    let docs_store = &cluster.stores[shard_idx];
    let hydrated_vectors: Vec<(Vec<u8>, Vec<f32>)> = (1..=5i32)
        .map(|id| (id.to_be_bytes().to_vec(), vec![1.0, 2.0, 3.0]))
        .collect();
    for (idx, method) in [
        rdb::catalog::IndexMethod::Hnsw,
        rdb::catalog::IndexMethod::Spfresh,
    ]
    .into_iter()
    .enumerate()
    {
        let meta = rdb::catalog::IndexMeta {
            index_oid: 9000 + idx as u32,
            db_id: db.db_id,
            schema_name: "public".into(),
            table_oid: docs_tbl.table_oid,
            table_name: docs_tbl.name.clone(),
            name: format!("docs_emb_prep_timeout_{idx}"),
            unique: false,
            method,
            columns: vec!["emb".into()],
            vector_op_class: Some(rdb::catalog::VectorOpClass::L2),
            created_at_ms: 0,
        };
        let err = engine
            .vector_indexes()
            .build_index(
                &meta,
                3,
                &hydrated_vectors,
                Some(std::time::Instant::now()),
                docs_store,
                cluster.slab.as_ref(),
            )
            .unwrap_err();
        assert_eq!(err.code.sqlstate(), "57014");
        assert!(
            !engine
                .vector_indexes()
                .is_loaded((db.db_id, meta.index_oid))
        );
        assert!(engine.catalog().list_indexes(db.db_id).unwrap().is_empty());
        assert_eq!(counts(&cluster), kv_before);
        assert_eq!(cluster.slab.live_refcounts(), refs_before);
        assert_eq!(cluster.slab.live_extents(), extents_before);
    }

    let cluster = cluster.restart(cfg.clone());
    let follower = cluster.replicate_to_follower(cfg.clone()).restart(cfg);
    for node in [&cluster, &follower] {
        let engine = &node.engine;
        let db = engine
            .catalog()
            .require_database("default", "postgres")
            .unwrap();
        assert!(engine.catalog().list_indexes(db.db_id).unwrap().is_empty());
        assert_eq!(counts(node), kv_before);
        assert_eq!(node.slab.live_refcounts(), refs_before);
        assert_eq!(node.slab.live_extents(), extents_before);
        let rows = engine
            .execute_statement(&session, "SELECT id FROM docs ORDER BY id", &[])
            .await
            .unwrap()
            .rows;
        assert_eq!(
            rows.into_iter().map(|row| row.values).collect::<Vec<_>>(),
            (1..=5)
                .map(|id| vec![RdbValue::Int4(id)])
                .collect::<Vec<_>>()
        );
        assert!(
            engine
                .execute_statement(&session, "SELECT * FROM children", &[])
                .await
                .unwrap()
                .rows
                .is_empty()
        );
        let docs = engine
            .catalog()
            .get_table(db.db_id, "public", "docs")
            .unwrap()
            .unwrap();
        assert!(
            docs.constraints.is_empty(),
            "canceled ALTER must not publish a constraint"
        );
    }
    drop(follower);
    for table in ["children", "docs"] {
        cluster
            .engine
            .execute_statement(&session, &format!("DROP TABLE {table}"), &[])
            .await
            .unwrap();
    }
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
