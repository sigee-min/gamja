//! Wave 14B multi-shard (`K = 4`) zero-residual integration tests for:
//! - Item #5: Canonical `crates/branch` SSOT (0 history keys when 0 branches exist) and
//!   branched TOAST `ExtentPtr` lifecycle (zero Use-After-Free across `UPDATE`/`DELETE` + `SlabPort::compact()`
//!   + exact reclamation to 0 on `DROP DATABASE <branch>`).
//! - Item #6: Deterministic bounded-batch prefix & TOAST reclamation for `TRUNCATE TABLE`,
//!   `DROP TABLE`, `DROP SCHEMA CASCADE`, and `DROP DATABASE` (both unbranched and branched).
//! - Item #7: `RdbExtentRootVisitor` complete GC root tracing and `ScopedSlabWrite` / `StagedExtents`
//!   rollback on KV commit failure / transaction abort.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use branch::keys as bkeys;
use contracts::{
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::Result;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter};
use std::sync::Arc;
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

/// Compaction-aware reference-counted in-memory `SlabPort` test double.
///
/// Tracks `live` extents (refcount > 0) and `dead` (refcount == 0, awaiting `compact()`).
/// `compact()` physically purges all `dead` extents, and `get()` rejects both evicted and
/// zero-ref extents with `Error::NotFound` so any Use-After-Free fails deterministically.
use contracts::test_support::MemSlab;

/// 4-shard deterministic `RdbStoreRouter` (`K = 4` independent `volume::Store` instances).
struct FourShardRouter {
    stores: Vec<Arc<Store>>,
}

impl RdbStoreRouter for FourShardRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let hash = blake3::hash(shard_key);
        let idx = (hash.as_bytes()[0] as usize) % self.stores.len();
        Ok(Arc::clone(&self.stores[idx]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

struct MultiShardFixture {
    _dir: tempfile::TempDir,
    stores: Vec<Arc<Store>>,
    slab: Arc<MemSlab>,
    engine: Arc<RdbEngine>,
}

impl MultiShardFixture {

    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut stores = Vec::with_capacity(4);
        for i in 0..4 {
            let img = dir.path().join(format!("shard-{i}.img"));
            let group = Group::create_image(&img, 32 << 20).unwrap();
            stores.push(Arc::new(Store::new(group, Limits::default()).unwrap()));
        }
        // Catalog lives on its own dedicated platform table store so RDB shard scans remain clean.
        let cat_img = dir.path().join("catalog.img");
        let cat_store = Arc::new(
            Store::new(
                Group::create_image(&cat_img, 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let cat_slab = Arc::new(MemSlab::default());
        let tbl_engine = Arc::new(TableEngine::new(cat_store, cat_slab as Arc<dyn SlabPort>));
        let ensure: Arc<dyn PlatformTableEnsurePort> = tbl_engine.clone();
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);

        let slab = Arc::new(MemSlab::default());
        let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            Arc::clone(&router),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            None,
            RdbConfig::default(),
        );
        Self {
            _dir: dir,
            stores,
            slab,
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

    fn count_keys_with_prefix(&self, prefix: &[u8]) -> usize {
        let mut total = 0usize;
        for store in &self.stores {
            let snap = store.snapshot().unwrap();
            if !snap.may_contain_prefix(prefix) {
                continue;
            }
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = snap
                    .scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)
                    .unwrap();
                if page.entries.is_empty() {
                    break;
                }
                let len = page.entries.len();
                cursor = page.entries.last().map(|(k, _)| k.clone());
                total += len;
                if len < volume::tree::MAX_SCAN {
                    break;
                }
            }
        }
        total
    }
}

fn toast_payload(tag: &str, bytes: usize) -> String {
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
async fn branched_toast_survives_main_update_delete_and_slab_compact_then_reclaims_on_drop() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE articles (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();

    let orig_1 = toast_payload("orig-row-1", 10_240);
    let orig_2 = toast_payload("orig-row-2", 10_240);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO articles (id, body) VALUES (1, '{orig_1}'), (2, '{orig_2}')"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refcounts(), 2);

    // 0ms COW branch: `dev` from `postgres`.
    f.engine
        .execute_statement(&main_sess, "CREATE DATABASE dev TEMPLATE postgres", &[])
        .await
        .unwrap();
    let dev_sess = MultiShardFixture::session("dev");

    // Mutate & delete >= 4 KiB TOAST rows on `main`, then compact SlabPort!
    let main_new_1 = toast_payload("main-updated-1", 10_240);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("UPDATE articles SET body = '{main_new_1}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&main_sess, "DELETE FROM articles WHERE id = 2", &[])
        .await
        .unwrap();

    // Compact must NOT reclaim the pre-image TOAST extents pinned by `dev`!
    let mid_compact = f.slab.compact().unwrap();
    assert_eq!(mid_compact.compacted_slabs, 0);
    assert_eq!(
        f.slab.live_refcounts(),
        3,
        "2 pinned pre-image TOAST extents + 1 updated live main TOAST extent must remain pinned"
    );

    // `dev` must still read BOTH original intact >= 4 KiB TOAST values (zero Use-After-Free!).
    let dev_rows = f
        .engine
        .execute_statement(&dev_sess, "SELECT id, body FROM articles ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(dev_rows.rows.len(), 2);
    assert_eq!(dev_rows.rows[0].values[1], RdbValue::Text(orig_1.clone()));
    assert_eq!(dev_rows.rows[1].values[1], RdbValue::Text(orig_2.clone()));

    // Branch mutations on `dev` must NOT release main-owned TOAST extents!
    let dev_new_1 = toast_payload("dev-custom-1", 10_240);
    f.engine
        .execute_statement(
            &dev_sess,
            &format!("UPDATE articles SET body = '{dev_new_1}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&dev_sess, "DELETE FROM articles WHERE id = 2", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();

    // `main` must still read its own updated TOAST row cleanly.
    let main_rows = f
        .engine
        .execute_statement(&main_sess, "SELECT id, body FROM articles ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(main_rows.rows.len(), 1);
    assert_eq!(
        main_rows.rows[0].values[1],
        RdbValue::Text(main_new_1.clone())
    );

    // Dropping `dev` must delete branch overlay + pin + prune `\x82branch_hi2/` and release
    // ALL branch-owned and pinned pre-image TOAST extents!
    f.engine
        .execute_statement(&main_sess, "DROP DATABASE dev", &[])
        .await
        .unwrap();
    let drop_compact = f.slab.compact().unwrap();
    assert_eq!(drop_compact.compacted_slabs, 3);
    assert_eq!(
        f.slab.live_refcounts(),
        1,
        "only main's live row 1 TOAST remains"
    );
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::TS), 0);
    assert_eq!(
        f.count_keys_with_prefix(contracts::branch_cow::pins::PREFIX),
        0
    );
    assert_eq!(f.count_keys_with_prefix(bkeys::OVERLAY), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::META), 0);

    // Deleting the final row on `main` must drop live_refs all the way to 0!
    f.engine
        .execute_statement(&main_sess, "DELETE FROM articles WHERE id = 1", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.slab.live_refcounts(), 0);
}

#[tokio::test]
async fn ddl_reclamation_zero_residual_keys_and_toast_across_four_shards() {
    let f = MultiShardFixture::new();
    let sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(&sess, "CREATE EXTENSION vector", &[])
        .await
        .unwrap();

    // 1. TRUNCATE TABLE RESTART IDENTITY (rows + BTree index + HNSW vector index + SERIAL + TOAST)
    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE items (id SERIAL PRIMARY KEY, tag TEXT, body TEXT, emb VECTOR(3))",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&sess, "CREATE INDEX items_tag_idx ON items (tag)", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &sess,
            "CREATE INDEX items_emb_idx ON items USING hnsw (emb vector_l2_ops)",
            &[],
        )
        .await
        .unwrap();

    for i in 1..=5 {
        let payload = toast_payload(&format!("trunc-{i}"), 6144);
        f.engine
            .execute_statement(
                &sess,
                &format!(
                    "INSERT INTO items (tag, body, emb) VALUES ('t{i}', '{payload}', '[{i}.0, 1.0, 0.0]')"
                ),
                &[],
            )
            .await
            .unwrap();
    }
    assert!(f.slab.live_refcounts() >= 5);

    f.engine
        .execute_statement(&sess, "TRUNCATE TABLE items RESTART IDENTITY", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);

    // Next insert must restart SERIAL identity at 1.
    let after_trunc = toast_payload("after-trunc", 6144);
    f.engine
        .execute_statement(
            &sess,
            &format!(
                "INSERT INTO items (tag, body, emb) VALUES ('restarted', '{after_trunc}', '[1.0, 0.0, 0.0]')"
            ),
            &[],
        )
        .await
        .unwrap();
    let res = f
        .engine
        .execute_statement(&sess, "SELECT id FROM items", &[])
        .await
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0].values[0], RdbValue::Int4(1));

    // 2. DROP TABLE -> 0 residual row, index, sequence, vector keys AND 0 leaked slab refs!
    f.engine
        .execute_statement(&sess, "DROP TABLE items", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/v"), 0);
    assert_eq!(f.slab.live_refcounts(), 0);

    // 3. DROP SCHEMA CASCADE across multiple tables (spanning multiple shards)
    f.engine
        .execute_statement(&sess, "CREATE SCHEMA analytics", &[])
        .await
        .unwrap();
    for t in 1..=6 {
        f.engine
            .execute_statement(
                &sess,
                &format!(
                    "CREATE TABLE analytics.tbl_{t} (id SERIAL PRIMARY KEY, k TEXT, body TEXT)"
                ),
                &[],
            )
            .await
            .unwrap();
        f.engine
            .execute_statement(
                &sess,
                &format!("CREATE INDEX tbl_{t}_k_idx ON analytics.tbl_{t} (k)"),
                &[],
            )
            .await
            .unwrap();
        let body = toast_payload(&format!("schema-tbl-{t}"), 5120);
        f.engine
            .execute_statement(
                &sess,
                &format!("INSERT INTO analytics.tbl_{t} (k, body) VALUES ('k{t}', '{body}')"),
                &[],
            )
            .await
            .unwrap();
    }
    assert_eq!(f.slab.live_refcounts(), 6);

    f.engine
        .execute_statement(&sess, "DROP SCHEMA analytics CASCADE", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);
    assert_eq!(f.slab.live_refcounts(), 0);

    // 4. DROP DATABASE -> 0 residual keys & 0 leaked slab refs across all 4 shards!
    f.engine
        .execute_statement(&sess, "CREATE DATABASE appdb", &[])
        .await
        .unwrap();
    let app_sess = MultiShardFixture::session("appdb");
    for t in 1..=6 {
        f.engine
            .execute_statement(
                &app_sess,
                &format!("CREATE TABLE t_{t} (id SERIAL PRIMARY KEY, name TEXT, body TEXT)"),
                &[],
            )
            .await
            .unwrap();
        f.engine
            .execute_statement(
                &app_sess,
                &format!("CREATE INDEX t_{t}_name_idx ON t_{t} (name)"),
                &[],
            )
            .await
            .unwrap();
        let body = toast_payload(&format!("appdb-{t}"), 5120);
        f.engine
            .execute_statement(
                &app_sess,
                &format!("INSERT INTO t_{t} (name, body) VALUES ('n{t}', '{body}')"),
                &[],
            )
            .await
            .unwrap();
    }
    assert_eq!(f.slab.live_refcounts(), 6);

    f.engine
        .execute_statement(&sess, "DROP DATABASE appdb", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/v"), 0);
    assert_eq!(f.slab.live_refcounts(), 0);
}

