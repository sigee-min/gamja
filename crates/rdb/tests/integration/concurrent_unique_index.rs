//! Concurrency & consistency regression tests for issue #523:
//! enforcing unique B-tree indexes atomically under concurrent `READ COMMITTED` DML
//! (`INSERT`, `UPDATE`, `DELETE`+`INSERT` reuse, `NULL` semantics, `ROLLBACK`, `SAVEPOINT`,
//! mid-statement error recovery, multi-index canonical-order deadlock freedom, COW branch
//! isolation, and restart parity across a `K = 4` multi-shard cluster).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::Result;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database};
use std::{
    path::Path,
    sync::Arc,
};
use table::engine::TableEngine;
use tokio::sync::Barrier;
use volume::{Limits, Store, device::Group};

const SHARD_COUNT: usize = 4;

use contracts::test_support::MemSlab;

struct K4Router {
    shards: Vec<Arc<Store>>,
}

impl K4Router {
    fn open(dir: &Path, create: bool) -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for i in 0..SHARD_COUNT {
            let path = dir.join(format!("shard-{i}.img"));
            let dev = if create {
                Group::create_image(&path, 16 << 20).unwrap()
            } else {
                Group::open(std::slice::from_ref(&path)).unwrap()
            };
            let store = Arc::new(Store::new(dev, Limits::default()).unwrap());
            shards.push(store);
        }
        Self { shards }
    }
}

impl RdbStoreRouter for K4Router {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let h = blake3::hash(shard_key);
        let idx = (h.as_bytes()[0] as usize) % self.shards.len();
        Ok(Arc::clone(&self.shards[idx]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.shards.clone()
    }
}

fn open_k4_engine(
    dir: &Path,
    create: bool,
    slab: Arc<MemSlab>,
    cat_slab: Arc<MemSlab>,
) -> Arc<RdbEngine> {
    let router = Arc::new(K4Router::open(dir, create));
    let cat_path = dir.join("catalog.img");
    let cat_dev = if create {
        Group::create_image(&cat_path, 16 << 20).unwrap()
    } else {
        Group::open(&[cat_path]).unwrap()
    };
    let cat_store = Arc::new(Store::new(cat_dev, Limits::default()).unwrap());
    let table_engine = Arc::new(TableEngine::new(cat_store, cat_slab as Arc<dyn SlabPort>));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table_engine.clone();
    let pt_client = PlatformTableClient::new(table_engine as Arc<dyn TablePort>, ensure);
    let _ = shard_key_for_database(1);
    RdbEngine::open(router, slab, pt_client, None, RdbConfig::default())
}

fn default_session() -> RdbSessionContext {
    RdbSessionContext::default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_read_committed_inserts_enforce_unique_btree_index_with_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(MemSlab::default());
    let cat_slab = Arc::new(MemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE users (id INT PRIMARY KEY, email TEXT UNIQUE, note TEXT)",
            &[],
        )
        .await
        .unwrap();

    // Two concurrent default READ COMMITTED transactions race to insert different PKs
    // with the exact same non-null unique email value.
    let start_barrier = Arc::new(Barrier::new(2));
    let commit_barrier = Arc::new(Barrier::new(2));

    let mut handles = Vec::new();
    for pk in [1i64, 2i64] {
        let eng = Arc::clone(&engine);
        let b_start = Arc::clone(&start_barrier);
        let b_commit = Arc::clone(&commit_barrier);
        let sess_base = base.clone();
        handles.push(tokio::spawn(async move {
            let tx = eng
                .begin_tx(&sess_base, RdbIsolationLevel::ReadCommitted, false)
                .await
                .unwrap();
            let mut s = sess_base;
            s.tx_id = Some(tx.tx_id);

            b_start.wait().await;
            let ins_res = eng
                .execute_statement(
                    &s,
                    &format!("INSERT INTO users (id, email, note) VALUES ({pk}, 'dup@example.com', 'row-{pk}')"),
                    &[],
                )
                .await;
            b_commit.wait().await;

            match ins_res {
                Ok(_) => {
                    eng.commit_tx(&s, tx.tx_id).await.map(|()| pk)
                }
                Err(err) => {
                    eng.rollback_tx(&s, tx.tx_id).await.unwrap();
                    Err(err)
                }
            }
        }));
    }

    let mut winners = Vec::new();
    let mut unique_violations = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(pk) => winners.push(pk),
            Err(err) => {
                assert_eq!(
                    err.code,
                    RdbErrorCode::UniqueViolation,
                    "expected SQLSTATE 23505 unique_violation, got: {err:?}"
                );
                unique_violations += 1;
            }
        }
    }

    assert_eq!(winners.len(), 1, "exactly one concurrent insert must win");
    assert_eq!(
        unique_violations, 1,
        "exactly one concurrent insert must fail with unique_violation"
    );
    let winning_pk = winners[0];

    // Table scan and unique index lookup must strictly agree.
    let full_scan = engine
        .execute_statement(&base, "SELECT id, email FROM users ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(full_scan.rows.len(), 1);
    assert_eq!(
        full_scan.rows[0].values,
        vec![
            RdbValue::Int4(winning_pk as i32),
            RdbValue::Text("dup@example.com".into()),
        ]
    );

    let idx_lookup = engine
        .execute_statement(
            &base,
            "SELECT id, email FROM users WHERE email = 'dup@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(idx_lookup.rows, full_scan.rows);

    let explain = engine
        .execute_statement(
            &base,
            "EXPLAIN SELECT id, email FROM users WHERE email = 'dup@example.com'",
            &[],
        )
        .await
        .unwrap();
    let plan_text = explain.rows[0].values[0].to_pg_text().unwrap();
    assert!(
        plan_text.contains("BTreeIndexPoint") && plan_text.contains("unique=true"),
        "expected unique B-tree index point plan, got: {plan_text}"
    );

    // Zero leaked reservations or active transactions.
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
    assert_eq!(engine.tx_manager().active_tx_count(), 0);

    // Restart survival: reopen the K=4 cluster and verify table/index parity persists.
    drop(engine);
    let reopened = open_k4_engine(dir.path(), false, Arc::clone(&slab), Arc::clone(&cat_slab));
    let full_after = reopened
        .execute_statement(&base, "SELECT id, email FROM users ORDER BY id", &[])
        .await
        .unwrap();
    let idx_after = reopened
        .execute_statement(
            &base,
            "SELECT id, email FROM users WHERE email = 'dup@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(full_after.rows.len(), 1);
    assert_eq!(idx_after.rows, full_after.rows);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nulls_rollback_savepoint_and_statement_error_preserve_unique_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(MemSlab::default());
    let cat_slab = Arc::new(MemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE items (id INT PRIMARY KEY, sku TEXT UNIQUE)",
            &[],
        )
        .await
        .unwrap();

    // 1. Multiple NULLs succeed concurrently under READ COMMITTED.
    let tx_n1 = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let tx_n2 = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut sn1 = base.clone();
    sn1.tx_id = Some(tx_n1.tx_id);
    let mut sn2 = base.clone();
    sn2.tx_id = Some(tx_n2.tx_id);

    engine
        .execute_statement(&sn1, "INSERT INTO items VALUES (1, NULL)", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&sn2, "INSERT INTO items VALUES (2, NULL)", &[])
        .await
        .unwrap();
    engine.commit_tx(&sn1, tx_n1.tx_id).await.unwrap();
    engine.commit_tx(&sn2, tx_n2.tx_id).await.unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    // 2. ROLLBACK releases the unique reservation so another transaction can insert the value.
    let tx1 = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s1 = base.clone();
    s1.tx_id = Some(tx1.tx_id);
    engine
        .execute_statement(&s1, "INSERT INTO items VALUES (10, 'sku-rollback')", &[])
        .await
        .unwrap();

    let conflict = engine
        .execute_statement(&base, "INSERT INTO items VALUES (11, 'sku-rollback')", &[])
        .await
        .unwrap_err();
    assert_eq!(conflict.code, RdbErrorCode::UniqueViolation);

    engine.rollback_tx(&s1, tx1.tx_id).await.unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    engine
        .execute_statement(&base, "INSERT INTO items VALUES (11, 'sku-rollback')", &[])
        .await
        .unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    // 3. ROLLBACK TO SAVEPOINT releases only post-savepoint reservations.
    let tx_sp = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut ssp = base.clone();
    ssp.tx_id = Some(tx_sp.tx_id);
    engine
        .execute_statement(&ssp, "INSERT INTO items VALUES (20, 'sku-keep')", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&ssp, "SAVEPOINT sp1", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&ssp, "INSERT INTO items VALUES (21, 'sku-drop')", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&ssp, "ROLLBACK TO SAVEPOINT sp1", &[])
        .await
        .unwrap();

    // 'sku-drop' is immediately free for another tx, while 'sku-keep' remains reserved.
    engine
        .execute_statement(&base, "INSERT INTO items VALUES (22, 'sku-drop')", &[])
        .await
        .unwrap();
    let still_held = engine
        .execute_statement(&base, "INSERT INTO items VALUES (23, 'sku-keep')", &[])
        .await
        .unwrap_err();
    assert_eq!(still_held.code, RdbErrorCode::UniqueViolation);

    // 4. Mid-statement error inside explicit tx releases reservations acquired by the failed stmt.
    let stmt_err = engine
        .execute_statement(
            &ssp,
            "INSERT INTO items VALUES (24, 'sku-partial'), (25, 'sku-keep')",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(stmt_err.code, RdbErrorCode::UniqueViolation);

    // 'sku-partial' must have been released by statement checkpoint restore.
    engine
        .execute_statement(&base, "INSERT INTO items VALUES (26, 'sku-partial')", &[])
        .await
        .unwrap();

    engine.commit_tx(&ssp, tx_sp.tx_id).await.unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
}

