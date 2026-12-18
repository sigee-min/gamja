//! Concurrency & consistency regression tests for #523 (unique B-tree index under READ COMMITTED).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{FourShardRouter, err, exec, new_platform_client, open_store};
use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    test_support::MemSlab,
};
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter};
use std::{path::Path, sync::Arc};
use tokio::sync::Barrier;

fn open_k4(dir: &Path, create: bool, slab: Arc<MemSlab>, cat_slab: Arc<MemSlab>) -> Arc<RdbEngine> {
    let stores = (0..4)
        .map(|i| open_store(&dir.join(format!("shard-{i}.img")), 16 << 20, create))
        .collect();
    let cat_store = open_store(&dir.join("catalog.img"), 16 << 20, create);
    let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter { stores });
    RdbEngine::open(
        router,
        slab as Arc<dyn SlabPort>,
        new_platform_client(&cat_store, &cat_slab),
        None,
        RdbConfig::default(),
    )
}

async fn begin_rc(
    eng: &RdbEngine,
    base: &RdbSessionContext,
) -> (RdbSessionContext, contracts::rdb::RdbTxId) {
    let tx = eng
        .begin_tx(base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s = base.clone();
    s.tx_id = Some(tx.tx_id);
    (s, tx.tx_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_read_committed_inserts_enforce_unique_btree_index_with_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let (slab, cat_slab) = (Arc::new(MemSlab::default()), Arc::new(MemSlab::default()));
    let eng = open_k4(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = RdbSessionContext::default();
    exec(
        &eng,
        &base,
        "CREATE TABLE users (id INT PRIMARY KEY, email TEXT UNIQUE, note TEXT)",
    )
    .await;

    let (b_start, b_commit) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let handles: Vec<_> = [1i64, 2i64]
        .into_iter()
        .map(|pk| {
            let (e, bs, bc, sb) = (Arc::clone(&eng), Arc::clone(&b_start), Arc::clone(&b_commit), base.clone());
            tokio::spawn(async move {
                let (s, tx) = begin_rc(&e, &sb).await;
                bs.wait().await;
                let res = e.execute_statement(&s, &format!("INSERT INTO users (id, email, note) VALUES ({pk}, 'dup@example.com', 'row-{pk}')"), &[]).await;
                bc.wait().await;
                match res {
                    Ok(_) => e.commit_tx(&s, tx).await.map(|()| pk),
                    Err(err) => {
                        e.rollback_tx(&s, tx).await.unwrap();
                        Err(err)
                    }
                }
            })
        })
        .collect();

    let (mut winners, mut violations) = (Vec::new(), 0usize);
    for h in handles {
        match h.await.unwrap() {
            Ok(pk) => winners.push(pk),
            Err(e) => {
                assert_eq!(e.code, RdbErrorCode::UniqueViolation);
                violations += 1;
            }
        }
    }
    assert_eq!((winners.len(), violations), (1, 1));

    let full = exec(&eng, &base, "SELECT id, email FROM users ORDER BY id").await;
    assert_eq!(
        (full.rows.len(), &full.rows[0].values),
        (
            1,
            &vec![
                RdbValue::Int4(winners[0] as i32),
                RdbValue::Text("dup@example.com".into())
            ]
        )
    );
    assert_eq!(
        exec(
            &eng,
            &base,
            "SELECT id, email FROM users WHERE email = 'dup@example.com'"
        )
        .await
        .rows,
        full.rows
    );
    let plan = exec(
        &eng,
        &base,
        "EXPLAIN SELECT id, email FROM users WHERE email = 'dup@example.com'",
    )
    .await
    .rows[0]
        .values[0]
        .to_pg_text()
        .unwrap();
    assert!(plan.contains("BTreeIndexPoint") && plan.contains("unique=true"));
    assert_eq!(
        (
            eng.tx_manager().active_unique_reservation_count(),
            eng.tx_manager().active_tx_count()
        ),
        (0, 0)
    );

    drop(eng);
    let reopened = open_k4(dir.path(), false, slab, cat_slab);
    let full2 = exec(&reopened, &base, "SELECT id, email FROM users ORDER BY id").await;
    assert_eq!(full2.rows.len(), 1);
    assert_eq!(
        exec(
            &reopened,
            &base,
            "SELECT id, email FROM users WHERE email = 'dup@example.com'"
        )
        .await
        .rows,
        full2.rows
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nulls_rollback_savepoint_and_statement_error_preserve_unique_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let eng = open_k4(
        dir.path(),
        true,
        Arc::new(MemSlab::default()),
        Arc::new(MemSlab::default()),
    );
    let base = RdbSessionContext::default();
    exec(
        &eng,
        &base,
        "CREATE TABLE items (id INT PRIMARY KEY, sku TEXT UNIQUE)",
    )
    .await;

    // 1. Multiple NULLs succeed concurrently.
    let ((sn1, tn1), (sn2, tn2)) = (begin_rc(&eng, &base).await, begin_rc(&eng, &base).await);
    exec(&eng, &sn1, "INSERT INTO items VALUES (1, NULL)").await;
    exec(&eng, &sn2, "INSERT INTO items VALUES (2, NULL)").await;
    eng.commit_tx(&sn1, tn1).await.unwrap();
    eng.commit_tx(&sn2, tn2).await.unwrap();
    assert_eq!(eng.tx_manager().active_unique_reservation_count(), 0);

    // 2. ROLLBACK releases unique reservation.
    let (s1, t1) = begin_rc(&eng, &base).await;
    exec(&eng, &s1, "INSERT INTO items VALUES (10, 'sku-rollback')").await;
    assert_eq!(
        err(&eng, &base, "INSERT INTO items VALUES (11, 'sku-rollback')")
            .await
            .code,
        RdbErrorCode::UniqueViolation
    );
    eng.rollback_tx(&s1, t1).await.unwrap();
    assert_eq!(eng.tx_manager().active_unique_reservation_count(), 0);
    exec(&eng, &base, "INSERT INTO items VALUES (11, 'sku-rollback')").await;

    // 3. SAVEPOINT rollback + mid-statement error release only rolled-back reservations.
    let (ssp, tsp) = begin_rc(&eng, &base).await;
    for sql in [
        "INSERT INTO items VALUES (20, 'sku-keep')",
        "SAVEPOINT sp1",
        "INSERT INTO items VALUES (21, 'sku-drop')",
        "ROLLBACK TO SAVEPOINT sp1",
    ] {
        exec(&eng, &ssp, sql).await;
    }
    exec(&eng, &base, "INSERT INTO items VALUES (22, 'sku-drop')").await;
    assert_eq!(
        err(&eng, &base, "INSERT INTO items VALUES (23, 'sku-keep')")
            .await
            .code,
        RdbErrorCode::UniqueViolation
    );
    assert_eq!(
        err(
            &eng,
            &ssp,
            "INSERT INTO items VALUES (24, 'sku-partial'), (25, 'sku-keep')"
        )
        .await
        .code,
        RdbErrorCode::UniqueViolation
    );
    exec(&eng, &base, "INSERT INTO items VALUES (26, 'sku-partial')").await;
    eng.commit_tx(&ssp, tsp).await.unwrap();
    assert_eq!(eng.tx_manager().active_unique_reservation_count(), 0);
}
