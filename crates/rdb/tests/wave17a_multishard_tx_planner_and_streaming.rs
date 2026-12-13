//! Wave 17A multi-shard (`K = 4`) integration & storage-invariant tests for:
//! - 17-1: Database-root shard co-location (`shard_key_for_database`) fixing multi-shard
//!   `BEGIN ... COMMIT` silent data disappearance, multi-table COW branch snapshot parity,
//!   cross-database shard distribution, and restart survival.
//! - 17-2: Unified `RdbAccessPlan` (`PkPoint`, `PkRange`, `BTreeIndexPoint`, `BTreeIndexRange`,
//!   `VectorTopK`, `StreamingSeqScan`) across `SELECT`, indexed `JOIN`, `UPDATE`, `DELETE`,
//!   `FOREIGN KEY`, and auto-synthesized `UNIQUE` B-tree indexes with 0 non-matching TOAST reads.
//! - 17-3: Transactional `pgvector` staging on `COMMIT`/`ROLLBACK`/`SAVEPOINT`/constraint error
//!   and exact `0`-residual `DROP INDEX` B-tree KV purge.
//! - 17-4: Streaming `OFFSET`/`LIMIT` early termination without reading the full table and
//!   fail-closed `RdbErrorCode::OutOfMemory` (`53200`) caps on query and `COPY TO STDOUT` buffers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use branch::keys as bkeys;
use bytes::Bytes;
use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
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
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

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

/// Reference-counted in-memory `SlabPort` with exact `get` / `get_batch` read counters to
/// prove zero non-matching TOAST reads on indexed `SELECT`/`UPDATE`/`DELETE`/`FK`/`UNIQUE`
/// and early termination on streaming `OFFSET`/`LIMIT` & `OutOfMemory`.
#[derive(Default)]
struct ReadCountingSlab {
    pins: contracts::test_support::TestPins,
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    next_off: Mutex<u32>,
    extent_reads: AtomicUsize,
}

impl ReadCountingSlab {
    fn reset_reads(&self) {
        self.extent_reads.store(0, Ordering::SeqCst);
    }

    fn extent_reads(&self) -> usize {
        self.extent_reads.load(Ordering::SeqCst)
    }

    fn live_refs(&self) -> usize {
        self.live.lock().values().map(|(_, refs)| *refs).sum()
    }
}

impl SlabPort for ReadCountingSlab {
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
        if let Some((_, refs)) = self.live.lock().get_mut(&ptr.byte_offset) {
            *refs += 1;
            return Ok(*ptr);
        }
        Err(Error::NotFound)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.extent_reads.fetch_add(1, Ordering::SeqCst);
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
        if let Some((_, refs)) = live.get_mut(&ptr.byte_offset) {
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                live.remove(&ptr.byte_offset);
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

/// 4-shard deterministic `RdbStoreRouter` (`K = 4`).
struct FourShardRouter {
    stores: Vec<Arc<Store>>,
}

impl FourShardRouter {
    fn shard_index(&self, shard_key: &[u8]) -> usize {
        let hash = blake3::hash(shard_key);
        (hash.as_bytes()[0] as usize) % self.stores.len()
    }
}

impl RdbStoreRouter for FourShardRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        Ok(Arc::clone(&self.stores[self.shard_index(shard_key)]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

struct FourShardFixture {
    _dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    stores: Vec<Arc<Store>>,
    slab: Arc<ReadCountingSlab>,
    cat_slab: Arc<ReadCountingSlab>,
    engine: Arc<RdbEngine>,
}

impl FourShardFixture {
    fn new(config: RdbConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shard_paths: Vec<PathBuf> = (0..4)
            .map(|i| dir.path().join(format!("shard-{i}.img")))
            .collect();
        let cat_path = dir.path().join("catalog.img");
        let slab = Arc::new(ReadCountingSlab::default());
        let cat_slab = Arc::new(ReadCountingSlab::default());
        let (stores, engine) =
            Self::open_engine(&shard_paths, &cat_path, true, &slab, &cat_slab, config);
        Self {
            _dir: dir,
            shard_paths,
            cat_path,
            stores,
            slab,
            cat_slab,
            engine,
        }
    }

    fn open_engine(
        shard_paths: &[PathBuf],
        cat_path: &PathBuf,
        create: bool,
        slab: &Arc<ReadCountingSlab>,
        cat_slab: &Arc<ReadCountingSlab>,
        config: RdbConfig,
    ) -> (Vec<Arc<Store>>, Arc<RdbEngine>) {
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
            cat_store,
            Arc::clone(cat_slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter {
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
        (stores, engine)
    }

    fn restart(self, config: RdbConfig) -> Self {
        let Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            slab,
            cat_slab,
            engine,
        } = self;
        drop(engine);
        drop(stores);
        let (stores, engine) =
            Self::open_engine(&shard_paths, &cat_path, false, &slab, &cat_slab, config);
        Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            slab,
            cat_slab,
            engine,
        }
    }

    fn session(db: &str) -> RdbSessionContext {
        RdbSessionContext {
            cluster: "default".into(),
            database: db.into(),
            schema: "public".into(),
            user: "postgres".into(),
            ..RdbSessionContext::default()
        }
    }

    fn count_keys_with_prefix(stores: &[Arc<Store>], prefix: &[u8]) -> usize {
        let mut total = 0usize;
        for store in stores {
            let snap = store.snapshot().unwrap();
            let iter = snap.scan_prefix_iter(prefix, volume::tree::MAX_SCAN);
            for res in iter {
                let _ = res.unwrap();
                total += 1;
            }
        }
        total
    }
}

fn toast_blob(tag: &str, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + tag.len() + 4);
    s.push_str(tag);
    s.push(':');
    while s.len() < bytes {
        s.push_str("0123456789abcdef");
    }
    s.truncate(bytes);
    s
}

#[tokio::test]
async fn wave17_1_multishard_begin_commit_cow_branch_and_restart_survival() {
    let f = FourShardFixture::new(RdbConfig::default());
    let main_sess = FourShardFixture::session("postgres");

    // Create 8 distinct tables in `postgres` (previously split across 4 shards, causing
    // ~75% of tables' `BEGIN ... COMMIT` writes to silently vanish!).
    for idx in 1..=8 {
        f.engine
            .execute_statement(
                &main_sess,
                &format!("CREATE TABLE t{idx} (id INT PRIMARY KEY, label TEXT NOT NULL)"),
                &[],
            )
            .await
            .unwrap();
    }

    // Multi-table explicit `BEGIN -> INSERT t1..t8 -> COMMIT` MUST atomically commit & stay visible!
    let tx = f
        .engine
        .begin_tx(&main_sess, RdbIsolationLevel::Serializable, false)
        .await
        .unwrap();
    let tx_sess = RdbSessionContext {
        tx_id: Some(tx.tx_id),
        ..main_sess.clone()
    };
    for idx in 1..=8 {
        f.engine
            .execute_statement(
                &tx_sess,
                &format!("INSERT INTO t{idx} (id, label) VALUES (1, 'tx-v1-t{idx}')"),
                &[],
            )
            .await
            .unwrap();
    }
    f.engine.commit_tx(&tx_sess, tx.tx_id).await.unwrap();

    for idx in 1..=8 {
        let res = f
            .engine
            .execute_statement(
                &main_sess,
                &format!("SELECT label FROM t{idx} WHERE id = 1"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(res.rows.len(), 1, "table t{idx} row vanished after COMMIT!");
        assert_eq!(
            res.rows[0].values[0],
            RdbValue::Text(format!("tx-v1-t{idx}"))
        );
    }

    // Different databases still distribute across multiple shards of `K = 4`.
    let mut observed_shards = BTreeSet::new();
    {
        let router = FourShardRouter {
            stores: f.stores.clone(),
        };
        for i in 0..16 {
            let db_name = format!("tenant_db_{i}");
            f.engine
                .execute_statement(&main_sess, &format!("CREATE DATABASE {db_name}"), &[])
                .await
                .unwrap();
            let meta = f
                .engine
                .catalog()
                .require_database("default", &db_name)
                .unwrap();
            observed_shards.insert(router.shard_index(&shard_key_for_database(meta.db_id)));
        }
    }
    assert!(
        observed_shards.len() >= 3,
        "expected databases to distribute across K=4 shards, only saw {observed_shards:?}"
    );

    // 0ms COW database branch snapshot parity across ALL tables in `postgres`.
    f.engine
        .execute_statement(
            &main_sess,
            "CREATE DATABASE snap_branch TEMPLATE postgres",
            &[],
        )
        .await
        .unwrap();
    let branch_sess = FourShardFixture::session("snap_branch");

    // Mutate all 8 tables in `postgres` inside a transaction after branch creation.
    let tx2 = f
        .engine
        .begin_tx(&main_sess, RdbIsolationLevel::RepeatableRead, false)
        .await
        .unwrap();
    let tx2_sess = RdbSessionContext {
        tx_id: Some(tx2.tx_id),
        ..main_sess.clone()
    };
    for idx in 1..=8 {
        f.engine
            .execute_statement(
                &tx2_sess,
                &format!("UPDATE t{idx} SET label = 'main-v2-t{idx}' WHERE id = 1"),
                &[],
            )
            .await
            .unwrap();
    }
    f.engine.commit_tx(&tx2_sess, tx2.tx_id).await.unwrap();

    // Verify exact single-generation snapshot parity on `snap_branch` vs mutated `postgres`.
    for idx in 1..=8 {
        let b_res = f
            .engine
            .execute_statement(
                &branch_sess,
                &format!("SELECT label FROM t{idx} WHERE id = 1"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            b_res.rows[0].values[0],
            RdbValue::Text(format!("tx-v1-t{idx}"))
        );
        let m_res = f
            .engine
            .execute_statement(
                &main_sess,
                &format!("SELECT label FROM t{idx} WHERE id = 1"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            m_res.rows[0].values[0],
            RdbValue::Text(format!("main-v2-t{idx}"))
        );
    }

    // Drop COW branch -> verify 0 residual branch pins/history/overlay keys!
    f.engine
        .execute_statement(&main_sess, "DROP DATABASE snap_branch", &[])
        .await
        .unwrap();
    assert_eq!(
        FourShardFixture::count_keys_with_prefix(&f.stores, bkeys::PIN),
        0
    );
    assert_eq!(
        FourShardFixture::count_keys_with_prefix(&f.stores, bkeys::HIST),
        0
    );
    assert_eq!(
        FourShardFixture::count_keys_with_prefix(&f.stores, bkeys::OVERLAY),
        0
    );

    // Full process restart survival across all 4 shard images.
    let f = f.restart(RdbConfig::default());
    for idx in 1..=8 {
        let res = f
            .engine
            .execute_statement(
                &main_sess,
                &format!("SELECT label FROM t{idx} WHERE id = 1"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(
            res.rows[0].values[0],
            RdbValue::Text(format!("main-v2-t{idx}"))
        );
    }
}

#[tokio::test]
async fn wave17_2_access_plan_pushdown_zero_full_table_toast_reads() {
    let f = FourShardFixture::new(RdbConfig::default());
    let sess = FourShardFixture::session("postgres");

    // Parent table with PK, column-level UNIQUE, table-level composite UNIQUE, non-unique B-tree index,
    // and an 8 KiB TOAST payload per row.
    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE users (\
                id INT PRIMARY KEY, \
                email TEXT UNIQUE NOT NULL, \
                tenant TEXT NOT NULL, \
                handle TEXT NOT NULL, \
                age INT NOT NULL, \
                bio TEXT NOT NULL, \
                UNIQUE (tenant, handle)\
             )",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&sess, "CREATE INDEX users_age_idx ON users (age)", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE orders (\
                oid INT PRIMARY KEY, \
                user_id INT NOT NULL REFERENCES users(id), \
                user_email TEXT NOT NULL REFERENCES users(email), \
                note TEXT NOT NULL\
             )",
            &[],
        )
        .await
        .unwrap();

    // Populate 60 users, each with a >= 4 KiB TOAST bio.
    for i in 1..=60 {
        let bio = toast_blob(&format!("user-{i}"), 6144);
        let tenant = format!("t{}", i % 5);
        f.engine
            .execute_statement(
                &sess,
                &format!(
                    "INSERT INTO users (id, email, tenant, handle, age, bio) \
                     VALUES ({i}, 'u{i}@example.com', '{tenant}', 'h{i}', {}, '{bio}')",
                    20 + i
                ),
                &[],
            )
            .await
            .unwrap();
    }
    assert_eq!(f.slab.live_refs(), 60);

    // 1. EXPLAIN verifies PkPoint, BTreeIndexPoint, BTreeIndexRange, PkRange.
    let exp_pk = f
        .engine
        .execute_statement(&sess, "EXPLAIN SELECT * FROM users WHERE id = 42", &[])
        .await
        .unwrap();
    assert!(
        exp_pk.rows[0].values[0]
            .to_pg_text()
            .unwrap()
            .contains("PkPoint"),
        "expected PkPoint, got {:?}",
        exp_pk.rows[0].values[0]
    );
    let exp_uniq = f
        .engine
        .execute_statement(
            &sess,
            "EXPLAIN SELECT * FROM users WHERE email = 'u42@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert!(
        exp_uniq.rows[0].values[0]
            .to_pg_text()
            .unwrap()
            .contains("BTreeIndexPoint"),
        "expected BTreeIndexPoint, got {:?}",
        exp_uniq.rows[0].values[0]
    );
    let exp_rng = f
        .engine
        .execute_statement(
            &sess,
            "EXPLAIN SELECT * FROM users WHERE age >= 50 AND age <= 52",
            &[],
        )
        .await
        .unwrap();
    assert!(
        exp_rng.rows[0].values[0]
            .to_pg_text()
            .unwrap()
            .contains("BTreeIndexRange"),
        "expected BTreeIndexRange, got {:?}",
        exp_rng.rows[0].values[0]
    );

    // 2. PK point SELECT reads EXACTLY 1 TOAST extent (0 non-matching rows hydrated!).
    f.slab.reset_reads();
    let pk_res = f
        .engine
        .execute_statement(&sess, "SELECT id, email FROM users WHERE id = 42", &[])
        .await
        .unwrap();
    assert_eq!(pk_res.rows.len(), 1);
    assert_eq!(pk_res.rows[0].values[0], RdbValue::Int4(42));
    assert_eq!(
        f.slab.extent_reads(),
        1,
        "PkPoint SELECT must read only 1 TOAST row"
    );

    // 3. Unique B-tree index point SELECT reads EXACTLY 1 TOAST extent.
    f.slab.reset_reads();
    let u_res = f
        .engine
        .execute_statement(
            &sess,
            "SELECT id FROM users WHERE email = 'u17@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(u_res.rows.len(), 1);
    assert_eq!(u_res.rows[0].values[0], RdbValue::Int4(17));
    assert_eq!(
        f.slab.extent_reads(),
        1,
        "BTreeIndexPoint SELECT must read only 1 TOAST row"
    );

    // 4. Composite UNIQUE B-tree index point SELECT reads EXACTLY 1 TOAST extent.
    f.slab.reset_reads();
    let cu_res = f
        .engine
        .execute_statement(
            &sess,
            "SELECT id FROM users WHERE tenant = 't2' AND handle = 'h12'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cu_res.rows.len(), 1);
    assert_eq!(cu_res.rows[0].values[0], RdbValue::Int4(12));
    assert_eq!(f.slab.extent_reads(), 1);

    // 5. B-tree range SELECT (`age BETWEEN 50 AND 52` -> 3 matching rows) reads EXACTLY 3 TOAST extents.
    f.slab.reset_reads();
    let rng_res = f
        .engine
        .execute_statement(
            &sess,
            "SELECT id FROM users WHERE age BETWEEN 50 AND 52 ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rng_res.rows.len(), 3);
    assert_eq!(
        f.slab.extent_reads(),
        3,
        "BTreeIndexRange must read only 3 matching TOAST rows"
    );

    // 6. PK range SELECT (`id > 57` -> 3 rows: 58, 59, 60) reads EXACTLY 3 TOAST extents.
    f.slab.reset_reads();
    let pk_rng = f
        .engine
        .execute_statement(&sess, "SELECT id FROM users WHERE id > 57 ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(pk_rng.rows.len(), 3);
    assert_eq!(
        f.slab.extent_reads(),
        3,
        "PkRange must read only 3 matching TOAST rows"
    );

    // 7. FOREIGN KEY parent existence check (referencing PK and UNIQUE email): ZERO TOAST reads!
    f.slab.reset_reads();
    f.engine
        .execute_statement(
            &sess,
            "INSERT INTO orders (oid, user_id, user_email, note) \
             VALUES (100, 42, 'u42@example.com', 'valid-order')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        f.slab.extent_reads(),
        0,
        "FK parent checks against PK & UNIQUE index must read 0 TOAST blobs"
    );
    // Missing parent fails closed with ForeignKeyViolation and 0 TOAST reads!
    f.slab.reset_reads();
    let fk_err = f
        .engine
        .execute_statement(
            &sess,
            "INSERT INTO orders (oid, user_id, user_email, note) \
             VALUES (101, 9999, 'u42@example.com', 'bad-order')",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(fk_err.code, RdbErrorCode::ForeignKeyViolation);
    assert_eq!(f.slab.extent_reads(), 0);

    // 8. Non-conflicting INSERT into table with multiple UNIQUE constraints reads 0 existing TOAST blobs!
    f.slab.reset_reads();
    let bio61 = toast_blob("user-61", 6144);
    f.engine
        .execute_statement(
            &sess,
            &format!(
                "INSERT INTO users (id, email, tenant, handle, age, bio) \
                 VALUES (61, 'u61@example.com', 't1', 'h61', 81, '{bio61}')"
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        f.slab.extent_reads(),
        0,
        "UNIQUE constraint check on INSERT must use backing B-tree index with 0 table scans"
    );

    // Duplicate composite UNIQUE fails closed via O(1) B-tree index lookup (reads only the 1 conflicting row).
    f.slab.reset_reads();
    let dup_err = f
        .engine
        .execute_statement(
            &sess,
            "INSERT INTO users (id, email, tenant, handle, age, bio) \
             VALUES (62, 'u62@example.com', 't2', 'h12', 30, 'small')",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.code, RdbErrorCode::UniqueViolation);
    assert_eq!(f.slab.extent_reads(), 1);

    // 9. Indexed JOIN (`orders JOIN users ON orders.user_id = users.id`): reads ONLY 1 user TOAST!
    f.slab.reset_reads();
    let join_res = f
        .engine
        .execute_statement(
            &sess,
            "SELECT o.oid, u.email FROM orders o JOIN users u ON o.user_id = u.id WHERE o.oid = 100",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(join_res.rows.len(), 1);
    assert_eq!(
        join_res.rows[0].values[1],
        RdbValue::Text("u42@example.com".into())
    );
    assert_eq!(
        f.slab.extent_reads(),
        1,
        "indexed JOIN must lookup only matched RHS user row without full-scanning users"
    );

    // 10. Indexed UPDATE (by secondary index `email`) reads ONLY 1 TOAST row!
    f.slab.reset_reads();
    let upd = f
        .engine
        .execute_statement(
            &sess,
            "UPDATE users SET age = 99 WHERE email = 'u25@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(upd.rows_affected, 1);
    assert_eq!(
        f.slab.extent_reads(),
        1,
        "B-tree indexed UPDATE must decode only 1 row"
    );

    // 11. Indexed DELETE (by PK `id = 61`) reads ONLY 1 TOAST row!
    f.slab.reset_reads();
    let del = f
        .engine
        .execute_statement(&sess, "DELETE FROM users WHERE id = 61", &[])
        .await
        .unwrap();
    assert_eq!(del.rows_affected, 1);
    assert_eq!(
        f.slab.extent_reads(),
        1,
        "PK indexed DELETE must decode only 1 row"
    );

    // 12. ALTER TABLE ADD CONSTRAINT UNIQUE synthesizes a backing unique B-tree index!
    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE tags (id INT PRIMARY KEY, code TEXT NOT NULL, payload TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    for i in 1..=25 {
        let p = toast_blob(&format!("tag-{i}"), 6144);
        f.engine
            .execute_statement(
                &sess,
                &format!("INSERT INTO tags (id, code, payload) VALUES ({i}, 'C{i}', '{p}')"),
                &[],
            )
            .await
            .unwrap();
    }
    f.engine
        .execute_statement(
            &sess,
            "ALTER TABLE tags ADD CONSTRAINT tags_code_uniq UNIQUE (code)",
            &[],
        )
        .await
        .unwrap();
    f.slab.reset_reads();
    let tag_res = f
        .engine
        .execute_statement(&sess, "SELECT id FROM tags WHERE code = 'C19'", &[])
        .await
        .unwrap();
    assert_eq!(tag_res.rows[0].values[0], RdbValue::Int4(19));
    assert_eq!(
        f.slab.extent_reads(),
        1,
        "ALTER TABLE ADD CONSTRAINT UNIQUE must back queries with an O(1) B-tree index"
    );
}

#[tokio::test]
async fn wave17_3_transactional_pgvector_staging_and_drop_index_kv_purge() {
    let f = FourShardFixture::new(RdbConfig::default());
    let sess = FourShardFixture::session("postgres");

    f.engine
        .execute_statement(&sess, "CREATE EXTENSION vector", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE docs (id INT PRIMARY KEY, tag TEXT NOT NULL, emb VECTOR(3) NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&sess, "CREATE INDEX docs_tag_idx ON docs (tag)", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &sess,
            "CREATE INDEX docs_emb_idx ON docs USING hnsw (emb vector_l2_ops)",
            &[],
        )
        .await
        .unwrap();

    // Commit baseline row 1 at [1, 0, 0].
    f.engine
        .execute_statement(
            &sess,
            "INSERT INTO docs (id, tag, emb) VALUES (1, 'base', '[1.0, 0.0, 0.0]')",
            &[],
        )
        .await
        .unwrap();

    // 1. BEGIN -> INSERT row 2 at [0, 1, 0] -> ROLLBACK: must NOT leak into vector_indexes!
    let tx_ins = f
        .engine
        .begin_tx(&sess, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let tx_ins_sess = RdbSessionContext {
        tx_id: Some(tx_ins.tx_id),
        ..sess.clone()
    };
    f.engine
        .execute_statement(
            &tx_ins_sess,
            "INSERT INTO docs (id, tag, emb) VALUES (2, 'dirty', '[0.0, 1.0, 0.0]')",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .rollback_tx(&tx_ins_sess, tx_ins.tx_id)
        .await
        .unwrap();

    // 2. BEGIN -> DELETE row 1 -> ROLLBACK: must NOT lose row 1 from vector_indexes!
    let tx_del = f
        .engine
        .begin_tx(&sess, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let tx_del_sess = RdbSessionContext {
        tx_id: Some(tx_del.tx_id),
        ..sess.clone()
    };
    f.engine
        .execute_statement(&tx_del_sess, "DELETE FROM docs WHERE id = 1", &[])
        .await
        .unwrap();
    f.engine
        .rollback_tx(&tx_del_sess, tx_del.tx_id)
        .await
        .unwrap();

    // 3. Multi-row INSERT failing on row 2 constraint violation must leave vector_indexes untouched!
    let err = f
        .engine
        .execute_statement(
            &sess,
            "INSERT INTO docs (id, tag, emb) VALUES (3, 'ok', '[0.0, 0.0, 1.0]'), (1, 'dup', '[0.0, 1.0, 0.0]')",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::UniqueViolation);

    // Verify Top-K search on vector_indexes returns ONLY row 1 (zero dirty inserts, zero lost deletes!).
    let db = f
        .engine
        .catalog()
        .require_database("default", "postgres")
        .unwrap();
    let tbl = f
        .engine
        .catalog()
        .get_table(db.db_id, "public", "docs")
        .unwrap()
        .unwrap();
    let indexes = f
        .engine
        .catalog()
        .list_indexes_for_table(db.db_id, tbl.table_oid)
        .unwrap();
    let vec_ix = indexes.iter().find(|ix| ix.name == "docs_emb_idx").unwrap();
    let router = FourShardRouter {
        stores: f.stores.clone(),
    };
    let store = router
        .store_for_shard(&shard_key_for_database(db.db_id))
        .unwrap();
    let hits = f
        .engine
        .vector_indexes()
        .search_top_k(
            (db.db_id, vec_ix.index_oid),
            &store,
            f.slab.as_ref(),
            rdb::vector_idx::VectorQueryParams {
                query: &[0.0, 1.0, 0.0],
                metric: vector::DistanceMetric::L2,
                top_k: 10,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        hits.len(),
        1,
        "vector index must contain ONLY committed row 1 (got {} hits)",
        hits.len()
    );

    // 4. SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT applies ONLY surviving vector ops!
    let tx_sp = f
        .engine
        .begin_tx(&sess, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let tx_sp_sess = RdbSessionContext {
        tx_id: Some(tx_sp.tx_id),
        ..sess.clone()
    };
    f.engine
        .execute_statement(
            &tx_sp_sess,
            "INSERT INTO docs (id, tag, emb) VALUES (4, 'keep', '[0.0, 1.0, 0.0]')",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&tx_sp_sess, "SAVEPOINT sp1", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &tx_sp_sess,
            "INSERT INTO docs (id, tag, emb) VALUES (5, 'drop', '[0.0, 0.0, 1.0]')",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&tx_sp_sess, "ROLLBACK TO SAVEPOINT sp1", &[])
        .await
        .unwrap();
    f.engine.commit_tx(&tx_sp_sess, tx_sp.tx_id).await.unwrap();

    let hits_after = f
        .engine
        .vector_indexes()
        .search_top_k(
            (db.db_id, vec_ix.index_oid),
            &store,
            f.slab.as_ref(),
            rdb::vector_idx::VectorQueryParams {
                query: &[0.0, 1.0, 0.0],
                metric: vector::DistanceMetric::L2,
                top_k: 10,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(hits_after.len(), 2, "expected committed rows 1 and 4 only");

    // 5. DROP INDEX must purge 100% of `index_prefix` KV entries from `volume::Store`!
    let btree_ix = indexes.iter().find(|ix| ix.name == "docs_tag_idx").unwrap();
    let idx_pfx = rdb::storage::keys::index_prefix(db.db_id, tbl.table_oid, btree_ix.index_oid);
    assert_eq!(
        FourShardFixture::count_keys_with_prefix(&f.stores, &idx_pfx),
        2,
        "expected 2 B-tree index KV entries before DROP INDEX"
    );
    f.engine
        .execute_statement(&sess, "DROP INDEX docs_tag_idx", &[])
        .await
        .unwrap();
    assert_eq!(
        FourShardFixture::count_keys_with_prefix(&f.stores, &idx_pfx),
        0,
        "DROP INDEX must leave 0 orphaned index_prefix KV keys in volume::Store"
    );
}

#[tokio::test]
async fn wave17_4_streaming_offset_limit_short_circuit_and_oom_memory_caps() {
    let cfg = RdbConfig {
        max_query_bytes: 32 * 1024,
        max_copy_out_bytes: 32 * 1024,
        ..RdbConfig::default()
    };
    let f = FourShardFixture::new(cfg);
    let sess = FourShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE big_docs (id INT PRIMARY KEY, parity TEXT NOT NULL, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    for i in 1..=80 {
        let parity = if i % 2 == 0 { "even" } else { "odd" };
        let body = toast_blob(&format!("doc-{i}"), 6144);
        f.engine
            .execute_statement(
                &sess,
                &format!(
                    "INSERT INTO big_docs (id, parity, body) VALUES ({i}, '{parity}', '{body}')"
                ),
                &[],
            )
            .await
            .unwrap();
    }

    // 1. Streaming `OFFSET 5 LIMIT 3` without WHERE skips 5 rows WITHOUT decoding TOAST
    //    and terminates immediately after 3 rows (reads EXACTLY 3 TOAST blobs out of 80!).
    f.slab.reset_reads();
    let page = f
        .engine
        .execute_statement(&sess, "SELECT id, body FROM big_docs OFFSET 5 LIMIT 3", &[])
        .await
        .unwrap();
    assert_eq!(page.rows.len(), 3);
    assert_eq!(
        f.slab.extent_reads(),
        3,
        "OFFSET 5 LIMIT 3 must skip 5 raw rows and stop after 3 TOAST reads"
    );

    // 2. Streaming `WHERE parity = 'even' LIMIT 3` filters inline and short-circuits after row 6!
    f.slab.reset_reads();
    let filtered = f
        .engine
        .execute_statement(
            &sess,
            "SELECT id FROM big_docs WHERE parity = 'even' LIMIT 3",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(filtered.rows.len(), 3);
    assert!(
        f.slab.extent_reads() <= 10,
        "streaming WHERE + LIMIT 3 should stop after ~6 rows, read {} extents",
        f.slab.extent_reads()
    );

    // 3. Unbounded SELECT exceeding `max_query_bytes` (32 KiB) fails closed with OutOfMemory (53200)
    //    and stops streaming immediately rather than materializing all 80 rows!
    f.slab.reset_reads();
    let q_oom = f
        .engine
        .execute_statement(&sess, "SELECT id, body FROM big_docs", &[])
        .await
        .unwrap_err();
    assert_eq!(q_oom.code, RdbErrorCode::OutOfMemory);
    assert_eq!(q_oom.sqlstate(), "53200");
    assert!(
        f.slab.extent_reads() < 15,
        "query OOM guard must abort streaming early, read {} extents",
        f.slab.extent_reads()
    );

    // 4. `COPY ... TO STDOUT` exceeding `max_copy_out_bytes` (32 KiB) fails closed with OutOfMemory!
    f.slab.reset_reads();
    let copy_oom = f
        .engine
        .copy_out(&sess, "COPY big_docs TO STDOUT")
        .await
        .unwrap_err();
    assert_eq!(copy_oom.code, RdbErrorCode::OutOfMemory);
    assert_eq!(copy_oom.sqlstate(), "53200");
    assert!(
        f.slab.extent_reads() < 15,
        "COPY TO STDOUT OOM guard must abort streaming early, read {} extents",
        f.slab.extent_reads()
    );

    // 5. `COPY big_docs (id, parity) TO STDOUT` (small columns only, < 32 KiB) succeeds cleanly!
    let copy_ok = f
        .engine
        .copy_out(&sess, "COPY big_docs (id, parity) TO STDOUT")
        .await
        .unwrap();
    assert_eq!(copy_ok.rows_exported, 80);
    assert!(copy_ok.payload.len() < 32 * 1024);
}
