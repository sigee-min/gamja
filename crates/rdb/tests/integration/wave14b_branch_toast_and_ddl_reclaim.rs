//! Wave 14B multi-shard (`K = 4`) zero-residual integration tests for branched TOAST & DDL reclaim.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{FourShardRouter, exec, new_platform_client, open_store};
use branch::keys as bkeys;
use contracts::{
    rdb::{RdbSessionContext, RdbValue},
    slab::SlabPort,
    test_support::MemSlab,
};
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter};
use std::sync::Arc;
use volume::Store;

struct MultiShardFixture {
    _dir: tempfile::TempDir,
    stores: Vec<Arc<Store>>,
    slab: Arc<MemSlab>,
    engine: Arc<RdbEngine>,
}

impl MultiShardFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let stores: Vec<_> = (0..4)
            .map(|i| open_store(&dir.path().join(format!("shard-{i}.img")), 32 << 20, true))
            .collect();
        let cat_store = open_store(&dir.path().join("catalog.img"), 32 << 20, true);
        let platform = new_platform_client(&cat_store, &Arc::new(MemSlab::default()));
        let slab = Arc::new(MemSlab::default());
        let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            router,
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
            ..Default::default()
        }
    }

    fn count_keys(&self, prefix: &[u8]) -> usize {
        self.stores
            .iter()
            .map(|store| {
                let snap = store.snapshot().unwrap();
                if !snap.may_contain_prefix(prefix) {
                    return 0;
                }
                let (mut total, mut cursor) = (0usize, None);
                loop {
                    let page = snap
                        .scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)
                        .unwrap();
                    let len = page.entries.len();
                    total += len;
                    cursor = page.entries.last().map(|(k, _)| k.clone());
                    if len < volume::tree::MAX_SCAN {
                        break total;
                    }
                }
            })
            .sum()
    }
}

fn toast_payload(tag: &str, bytes: usize) -> String {
    let mut s = format!("{tag}:");
    while s.len() < bytes {
        s.push_str("0123456789abcdef");
    }
    s.truncate(bytes);
    s
}

#[tokio::test]
async fn branched_toast_survives_main_update_delete_and_slab_compact_then_reclaims_on_drop() {
    let f = MultiShardFixture::new();
    let main_s = MultiShardFixture::session("postgres");
    exec(
        &f.engine,
        &main_s,
        "CREATE TABLE articles (id INT PRIMARY KEY, body TEXT NOT NULL)",
    )
    .await;

    let (orig_1, orig_2) = (
        toast_payload("orig-row-1", 10_240),
        toast_payload("orig-row-2", 10_240),
    );
    exec(
        &f.engine,
        &main_s,
        &format!("INSERT INTO articles (id, body) VALUES (1, '{orig_1}'), (2, '{orig_2}')"),
    )
    .await;
    assert_eq!(f.slab.live_refcounts(), 2);

    exec(&f.engine, &main_s, "CREATE DATABASE dev TEMPLATE postgres").await;
    let dev_s = MultiShardFixture::session("dev");

    let main_new_1 = toast_payload("main-updated-1", 10_240);
    exec(
        &f.engine,
        &main_s,
        &format!("UPDATE articles SET body = '{main_new_1}' WHERE id = 1"),
    )
    .await;
    exec(&f.engine, &main_s, "DELETE FROM articles WHERE id = 2").await;
    assert_eq!(
        (
            f.slab.compact().unwrap().compacted_slabs,
            f.slab.live_refcounts()
        ),
        (0, 3)
    );

    let dev_rows = exec(
        &f.engine,
        &dev_s,
        "SELECT id, body FROM articles ORDER BY id",
    )
    .await
    .rows;
    assert_eq!(
        (
            dev_rows.len(),
            &dev_rows[0].values[1],
            &dev_rows[1].values[1]
        ),
        (2, &RdbValue::Text(orig_1), &RdbValue::Text(orig_2))
    );

    let dev_new_1 = toast_payload("dev-custom-1", 10_240);
    exec(
        &f.engine,
        &dev_s,
        &format!("UPDATE articles SET body = '{dev_new_1}' WHERE id = 1"),
    )
    .await;
    exec(&f.engine, &dev_s, "DELETE FROM articles WHERE id = 2").await;
    let _ = f.slab.compact().unwrap();

    let main_rows = exec(
        &f.engine,
        &main_s,
        "SELECT id, body FROM articles ORDER BY id",
    )
    .await
    .rows;
    assert_eq!(
        (main_rows.len(), &main_rows[0].values[1]),
        (1, &RdbValue::Text(main_new_1))
    );

    exec(&f.engine, &main_s, "DROP DATABASE dev").await;
    assert_eq!(
        (
            f.slab.compact().unwrap().compacted_slabs,
            f.slab.live_refcounts()
        ),
        (3, 1)
    );
    for p in [
        bkeys::HIST,
        bkeys::HIST_GEN,
        bkeys::TS,
        contracts::branch_cow::pins::PREFIX,
        bkeys::OVERLAY,
        bkeys::META,
    ] {
        assert_eq!(f.count_keys(p), 0);
    }
    exec(&f.engine, &main_s, "DELETE FROM articles WHERE id = 1").await;
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.slab.live_refcounts(), 0);
}

#[tokio::test]
async fn ddl_reclamation_zero_residual_keys_and_toast_across_four_shards() {
    let f = MultiShardFixture::new();
    let s = MultiShardFixture::session("postgres");
    exec(&f.engine, &s, "CREATE EXTENSION vector").await;

    // 1. TRUNCATE TABLE RESTART IDENTITY + DROP TABLE.
    exec(
        &f.engine,
        &s,
        "CREATE TABLE items (id SERIAL PRIMARY KEY, tag TEXT, body TEXT, emb VECTOR(3))",
    )
    .await;
    exec(&f.engine, &s, "CREATE INDEX items_tag_idx ON items (tag)").await;
    exec(
        &f.engine,
        &s,
        "CREATE INDEX items_emb_idx ON items USING hnsw (emb vector_l2_ops)",
    )
    .await;
    for i in 1..=5 {
        let p = toast_payload(&format!("trunc-{i}"), 6144);
        exec(
            &f.engine,
            &s,
            &format!(
                "INSERT INTO items (tag, body, emb) VALUES ('t{i}', '{p}', '[{i}.0, 1.0, 0.0]')"
            ),
        )
        .await;
    }
    assert!(f.slab.live_refcounts() >= 5);

    exec(&f.engine, &s, "TRUNCATE TABLE items RESTART IDENTITY").await;
    let _ = f.slab.compact().unwrap();
    for p in [b"\x83rdb/r", b"\x83rdb/i", b"\x83rdb/q"] {
        assert_eq!(f.count_keys(p), 0);
    }
    let after = toast_payload("after-trunc", 6144);
    exec(
        &f.engine,
        &s,
        &format!(
            "INSERT INTO items (tag, body, emb) VALUES ('restarted', '{after}', '[1.0, 0.0, 0.0]')"
        ),
    )
    .await;
    assert_eq!(
        exec(&f.engine, &s, "SELECT id FROM items").await.rows[0].values[0],
        RdbValue::Int4(1)
    );

    exec(&f.engine, &s, "DROP TABLE items").await;
    let _ = f.slab.compact().unwrap();
    for p in [b"\x83rdb/r", b"\x83rdb/i", b"\x83rdb/q", b"\x83rdb/v"] {
        assert_eq!(f.count_keys(p), 0);
    }
    assert_eq!(f.slab.live_refcounts(), 0);

    // 2. DROP SCHEMA CASCADE + DROP DATABASE across all 4 shards.
    exec(&f.engine, &s, "CREATE SCHEMA analytics").await;
    for t in 1..=6 {
        exec(
            &f.engine,
            &s,
            &format!("CREATE TABLE analytics.tbl_{t} (id SERIAL PRIMARY KEY, k TEXT, body TEXT)"),
        )
        .await;
        exec(
            &f.engine,
            &s,
            &format!("CREATE INDEX tbl_{t}_k_idx ON analytics.tbl_{t} (k)"),
        )
        .await;
        let body = toast_payload(&format!("schema-tbl-{t}"), 5120);
        exec(
            &f.engine,
            &s,
            &format!("INSERT INTO analytics.tbl_{t} (k, body) VALUES ('k{t}', '{body}')"),
        )
        .await;
    }
    assert_eq!(f.slab.live_refcounts(), 6);
    exec(&f.engine, &s, "DROP SCHEMA analytics CASCADE").await;
    let _ = f.slab.compact().unwrap();
    for p in [b"\x83rdb/r", b"\x83rdb/i", b"\x83rdb/q"] {
        assert_eq!(f.count_keys(p), 0);
    }
    assert_eq!(f.slab.live_refcounts(), 0);

    exec(&f.engine, &s, "CREATE DATABASE appdb").await;
    let app = MultiShardFixture::session("appdb");
    for t in 1..=6 {
        exec(
            &f.engine,
            &app,
            &format!("CREATE TABLE t_{t} (id SERIAL PRIMARY KEY, name TEXT, body TEXT)"),
        )
        .await;
        exec(
            &f.engine,
            &app,
            &format!("CREATE INDEX t_{t}_name_idx ON t_{t} (name)"),
        )
        .await;
        let body = toast_payload(&format!("appdb-{t}"), 5120);
        exec(
            &f.engine,
            &app,
            &format!("INSERT INTO t_{t} (name, body) VALUES ('n{t}', '{body}')"),
        )
        .await;
    }
    assert_eq!(f.slab.live_refcounts(), 6);
    exec(&f.engine, &s, "DROP DATABASE appdb").await;
    let _ = f.slab.compact().unwrap();
    for p in [b"\x83rdb/r", b"\x83rdb/i", b"\x83rdb/q", b"\x83rdb/v"] {
        assert_eq!(f.count_keys(p), 0);
    }
    assert_eq!(f.slab.live_refcounts(), 0);
}
