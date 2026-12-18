//! End-to-end `crates/rdb` distributed MVCC SQL engine integration test suite.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    sqs::SqsPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
    test_support::RecordingSqs,
};

use rdb::{RdbConfig, RdbEngine, SingleStoreRouter};
use std::sync::Arc;
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

use contracts::test_support::MemSlab;

struct TestHarness {
    _dir: tempfile::TempDir,
    _store: Arc<Store>,
    slab: Arc<MemSlab>,
    sqs: Arc<RecordingSqs>,
    engine: Arc<RdbEngine>,
}

fn open_store(path: &std::path::Path, create: bool) -> Arc<Store> {
    let group = if create {
        Group::create_image(path, 32 << 20).expect("create image")
    } else {
        Group::open(std::slice::from_ref(&path.to_path_buf())).expect("reopen image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("store"))
}

fn new_platform_client(store: &Arc<Store>, slab: &Arc<MemSlab>) -> PlatformTableClient {
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(store),
        Arc::clone(slab) as Arc<dyn SlabPort>,
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = tbl_engine.clone();
    PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure)
}

fn new_harness() -> TestHarness {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open_store(&dir.path().join("rdb-test.img"), true);
    let slab = Arc::new(MemSlab::default());
    let platform = new_platform_client(&store, &slab);
    let sqs = Arc::new(RecordingSqs::with_lookup(
        "https://sqs.us-east-1.gamja.local",
    ));
    let router = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
    let engine = RdbEngine::open(
        router,
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        platform,
        Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
        RdbConfig::default(),
    );
    TestHarness {
        _dir: dir,
        _store: store,
        slab,
        sqs,
        engine,
    }
}

#[tokio::test]
async fn sql_ddl_dml_joins_aggregates_upsert_returning_jsonb_and_copy() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE users (
                id BIGSERIAL PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                dept TEXT NOT NULL,
                salary INT4 CHECK (salary >= 0),
                meta JSONB
            )",
            &[],
        )
        .await
        .unwrap();

    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE orders (
                id BIGSERIAL PRIMARY KEY,
                user_id BIGINT REFERENCES users(id),
                amount INT4 NOT NULL
            )",
            &[],
        )
        .await
        .unwrap();

    // INSERT + RETURNING + $N parameter binding
    let r = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary, meta)
             VALUES ($1, 'eng', 120, '{\"tier\":\"gold\",\"tags\":[\"rust\",\"db\"]}'::jsonb),
                    ('bob@x.io', 'eng', 100, '{\"tier\":\"silver\"}'::jsonb),
                    ('carol@x.io', 'sales', 90, NULL)
             RETURNING id, email",
            &[RdbValue::Text("alice@x.io".into())],
        )
        .await
        .unwrap();
    assert_eq!(r.rows.len(), 3);
    assert_eq!(r.rows[0].values[0], RdbValue::Int8(1));
    assert_eq!(r.rows[0].values[1], RdbValue::Text("alice@x.io".into()));

    // UNIQUE violation -> SQLSTATE 23505
    let dup = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary) VALUES ('alice@x.io', 'eng', 130)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, RdbErrorCode::UniqueViolation);
    assert_eq!(dup.sqlstate(), "23505");

    // CHECK violation -> SQLSTATE 23514
    let chk = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary) VALUES ('neg@x.io', 'eng', -5)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(chk.code, RdbErrorCode::CheckViolation);

    // FOREIGN KEY violation -> SQLSTATE 23503
    let fk = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO orders (user_id, amount) VALUES (999, 50)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(fk.code, RdbErrorCode::ForeignKeyViolation);

    // ON CONFLICT DO UPDATE + RETURNING
    let ups = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary) VALUES ('alice@x.io', 'eng', 150)
             ON CONFLICT (email) DO UPDATE SET salary = EXCLUDED.salary
             RETURNING id, salary",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ups.rows[0].values[1], RdbValue::Int4(150));

    // JSONB -> / ->> + CTE (WITH) + CASE WHEN + COALESCE
    let j = h
        .engine
        .execute_statement(
            &s,
            "WITH top_eng AS (SELECT email, meta->>'tier' AS tier, COALESCE(salary, 0) AS sal FROM users WHERE dept = 'eng')
             SELECT email, tier, CASE WHEN sal >= 140 THEN 'senior' ELSE 'mid' END AS lvl
             FROM top_eng ORDER BY sal DESC",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(j.rows.len(), 2);
    assert_eq!(j.rows[0].values[1], RdbValue::Text("gold".into()));
    assert_eq!(j.rows[0].values[2], RdbValue::Text("senior".into()));

    // JOIN + GROUP BY + HAVING + aggregates
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO orders (user_id, amount) VALUES (1, 40), (1, 60), (2, 25)",
            &[],
        )
        .await
        .unwrap();
    let agg = h
        .engine
        .execute_statement(
            &s,
            "SELECT u.dept, COUNT(*) AS cnt, SUM(o.amount) AS total
             FROM users u INNER JOIN orders o ON u.id = o.user_id
             GROUP BY u.dept HAVING SUM(o.amount) > 50",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(agg.rows.len(), 1);
    assert_eq!(agg.rows[0].values[0], RdbValue::Text("eng".into()));
    assert_eq!(agg.rows[0].values[1], RdbValue::Int8(3));
    assert_eq!(agg.rows[0].values[2], RdbValue::Int8(125));

    // COPY IN & COPY OUT
    let copy_res = h
        .engine
        .copy_in(
            &s,
            "COPY orders (user_id, amount) FROM STDIN WITH (FORMAT csv)",
            b"3,77\n2,33\n",
        )
        .await
        .unwrap();
    assert_eq!(copy_res.rows_affected, 2);
    let exported = h
        .engine
        .copy_out(
            &s,
            "COPY orders (user_id, amount) TO STDOUT WITH (FORMAT csv)",
        )
        .await
        .unwrap();
    assert_eq!(exported.rows_exported, 5);

    // UPDATE ... RETURNING sees new rows; DELETE ... RETURNING sees old rows; affected counts match.
    let upd = h
        .engine
        .execute_statement(
            &s,
            "UPDATE orders SET amount = amount + 10 WHERE user_id = 1 RETURNING amount",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(upd.rows_affected, 2);
    assert_eq!(upd.rows[0].values, vec![RdbValue::Int4(50)]);
    assert_eq!(upd.rows[1].values, vec![RdbValue::Int4(70)]);

    let del = h
        .engine
        .execute_statement(
            &s,
            "DELETE FROM orders WHERE user_id = 1 RETURNING amount",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(del.rows_affected, 2);
    assert_eq!(del.rows[0].values, vec![RdbValue::Int4(50)]);
    assert_eq!(del.rows[1].values, vec![RdbValue::Int4(70)]);
}

#[tokio::test]
async fn slab_toast_offloads_large_columns_and_releases_on_update_and_delete() {
    let h = new_harness();
    let s = RdbSessionContext::default();
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE blobs (id INT4 PRIMARY KEY, body TEXT)",
            &[],
        )
        .await
        .unwrap();

    let big1 = "X".repeat(12_000);
    let big2 = "Y".repeat(10_000);
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO blobs (id, body) VALUES (1, $1)",
            &[RdbValue::Text(big1.clone())],
        )
        .await
        .unwrap();
    assert_eq!(h.slab.live_refcounts(), 1);

    let sel = h
        .engine
        .execute_statement(&s, "SELECT body FROM blobs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(sel.rows[0].values[0], RdbValue::Text(big1));

    // UPDATE releases old TOAST extent and allocates new one -> still 1 live ref!
    h.engine
        .execute_statement(
            &s,
            "UPDATE blobs SET body = $1 WHERE id = 1",
            &[RdbValue::Text(big2.clone())],
        )
        .await
        .unwrap();
    assert_eq!(h.slab.live_refcounts(), 1);
    let sel2 = h
        .engine
        .execute_statement(&s, "SELECT body FROM blobs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(sel2.rows[0].values[0], RdbValue::Text(big2));

    // DELETE cleanly releases TOAST ref -> 0 live refs!
    h.engine
        .execute_statement(&s, "DELETE FROM blobs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(h.slab.live_refcounts(), 0);
}

#[tokio::test]
async fn interactive_mvcc_savepoint_for_update_and_ssi_40001_conflicts() {
    let h = new_harness();
    let base = RdbSessionContext::default();
    h.engine
        .execute_statement(
            &base,
            "CREATE TABLE accounts (id INT4 PRIMARY KEY, bal INT4 NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &base,
            "INSERT INTO accounts (id, bal) VALUES (1, 100), (2, 100)",
            &[],
        )
        .await
        .unwrap();

    // 1. BEGIN + SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT
    let tx = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::RepeatableRead, false)
        .await
        .unwrap();
    let mut s1 = base.clone();
    s1.tx_id = Some(tx.tx_id);
    s1.isolation = RdbIsolationLevel::RepeatableRead;
    h.engine
        .execute_statement(&s1, "UPDATE accounts SET bal = 200 WHERE id = 1", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s1, "SAVEPOINT sp1", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s1, "UPDATE accounts SET bal = 999 WHERE id = 2", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s1, "ROLLBACK TO SAVEPOINT sp1", &[])
        .await
        .unwrap();
    h.engine.commit_tx(&s1, tx.tx_id).await.unwrap();

    let after = h
        .engine
        .execute_statement(&base, "SELECT id, bal FROM accounts ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(after.rows[0].values[1], RdbValue::Int4(200));
    assert_eq!(after.rows[1].values[1], RdbValue::Int4(100));

    // 2. SELECT ... FOR UPDATE row lock conflict -> SQLSTATE 40001
    let t_lock1 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let t_lock2 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut sl1 = base.clone();
    sl1.tx_id = Some(t_lock1.tx_id);
    let mut sl2 = base.clone();
    sl2.tx_id = Some(t_lock2.tx_id);
    h.engine
        .execute_statement(&sl1, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap();
    let lock_err = h
        .engine
        .execute_statement(&sl2, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap_err();
    assert_eq!(lock_err.code, RdbErrorCode::SerializationFailure);
    assert_eq!(lock_err.sqlstate(), "40001");
    h.engine.rollback_tx(&sl1, t_lock1.tx_id).await.unwrap();
    h.engine.rollback_tx(&sl2, t_lock2.tx_id).await.unwrap();

    // 3. Serializable Snapshot Isolation (SSI) write-skew conflict -> SQLSTATE 40001
    let ssi1 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::Serializable, false)
        .await
        .unwrap();
    let ssi2 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::Serializable, false)
        .await
        .unwrap();
    let mut sx1 = base.clone();
    sx1.tx_id = Some(ssi1.tx_id);
    sx1.isolation = RdbIsolationLevel::Serializable;
    let mut sx2 = base.clone();
    sx2.tx_id = Some(ssi2.tx_id);
    sx2.isolation = RdbIsolationLevel::Serializable;

    // Both read the table and update disjoint rows -> classic SSI write-skew!
    h.engine
        .execute_statement(&sx1, "SELECT SUM(bal) FROM accounts", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&sx2, "SELECT SUM(bal) FROM accounts", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&sx1, "UPDATE accounts SET bal = 0 WHERE id = 1", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&sx2, "UPDATE accounts SET bal = 0 WHERE id = 2", &[])
        .await
        .unwrap();
    h.engine.commit_tx(&sx1, ssi1.tx_id).await.unwrap();
    let skew_err = h.engine.commit_tx(&sx2, ssi2.tx_id).await.unwrap_err();
    assert_eq!(skew_err.code, RdbErrorCode::SerializationFailure);
    assert_eq!(skew_err.sqlstate(), "40001");
}

#[tokio::test]
async fn pgvector_hnsw_and_spfresh_indexes_and_distance_operators() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    h.engine
        .execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS vector", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE embeddings (id INT4 PRIMARY KEY, label TEXT, emb vector(3))",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO embeddings (id, label, emb) VALUES
             (1, 'east', '[1.0, 0.0, 0.0]'::vector(3)),
             (2, 'north', '[0.0, 1.0, 0.0]'::vector(3)),
             (3, 'near-east', '[0.9, 0.1, 0.0]'::vector(3))",
            &[],
        )
        .await
        .unwrap();

    // HNSW index over L2
    h.engine
        .execute_statement(
            &s,
            "CREATE INDEX idx_emb_hnsw ON embeddings USING hnsw (emb vector_l2_ops)",
            &[],
        )
        .await
        .unwrap();
    let top2 = h
        .engine
        .execute_statement(
            &s,
            "SELECT id, label, emb <-> $1 AS l2, emb <=> $1 AS cos, emb <#> $1 AS ip
             FROM embeddings ORDER BY emb <-> $1 LIMIT 2",
            &[RdbValue::Vector(vec![1.0, 0.0, 0.0])],
        )
        .await
        .unwrap();
    assert_eq!(top2.rows.len(), 2);
    assert_eq!(top2.rows[0].values[0], RdbValue::Int4(1));
    assert_eq!(top2.rows[1].values[0], RdbValue::Int4(3));

    // SPFresh index over cosine
    h.engine
        .execute_statement(
            &s,
            "CREATE INDEX idx_emb_spfresh ON embeddings USING spfresh (emb vector_cosine_ops)",
            &[],
        )
        .await
        .unwrap();
    let cos_top = h
        .engine
        .execute_statement(
            &s,
            "SELECT id FROM embeddings ORDER BY emb <=> '[0.0, 1.0, 0.0]'::vector(3) LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cos_top.rows[0].values[0], RdbValue::Int4(2));
}

#[tokio::test]
async fn aws_sqs_transactional_outbox_delivers_on_commit_and_drops_on_rollback() {
    let h = new_harness();
    let s = RdbSessionContext::default();
    h.engine
        .execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS aws_commons", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS aws_sqs", &[])
        .await
        .unwrap();

    // 1. Rolled-back transaction MUST drop staged SQS outbox messages.
    let tx_rb = h
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s_rb = s.clone();
    s_rb.tx_id = Some(tx_rb.tx_id);
    h.engine
        .execute_statement(
            &s_rb,
            "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'dropped-body')",
            &[],
        )
        .await
        .unwrap();
    assert!(h.sqs.messages().is_empty());
    h.engine.rollback_tx(&s_rb, tx_rb.tx_id).await.unwrap();
    assert!(h.sqs.messages().is_empty());

    // 2. Committed transaction delivers staged outbox atomically on COMMIT.
    let tx_ok = h
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s_ok = s.clone();
    s_ok.tx_id = Some(tx_ok.tx_id);
    h.engine
        .execute_statement(
            &s_ok,
            "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'committed-body', 'grp-1', 'dedup-1')",
            &[],
        )
        .await
        .unwrap();
    assert!(
        h.sqs.messages().is_empty(),
        "must not deliver before COMMIT"
    );
    h.engine.commit_tx(&s_ok, tx_ok.tx_id).await.unwrap();
    let sent = h.sqs.messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].message_body, "committed-body");
    assert_eq!(sent[0].message_group_id.as_deref(), Some("grp-1"));
    assert_eq!(sent[0].message_deduplication_id.as_deref(), Some("dedup-1"));
}

#[tokio::test]
async fn zero_copy_cow_sql_branching_time_travel_pg_catalog_and_rds_iam_roles() {
    let h = new_harness();
    let mut prod = RdbSessionContext::default();
    h.engine
        .execute_statement(&prod, "CREATE DATABASE prod", &[])
        .await
        .unwrap();
    prod.database = "prod".into();
    h.engine
        .execute_statement(
            &prod,
            "CREATE TABLE items (id INT4 PRIMARY KEY, name TEXT)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &prod,
            "INSERT INTO items (id, name) VALUES (1, 'v1-original')",
            &[],
        )
        .await
        .unwrap();
    let gen_v1 = h.engine.pin_time_travel("rdb/pin_v1").unwrap();
    assert_eq!(gen_v1, h.engine.current_commit_seq());

    // Update prod to v2
    h.engine
        .execute_statement(
            &prod,
            "UPDATE items SET name = 'v2-updated' WHERE id = 1",
            &[],
        )
        .await
        .unwrap();

    // AS OF SYSTEM TIME <gen_v1> reads v1-original!
    let hist = h
        .engine
        .execute_statement(
            &prod,
            &format!("SELECT name FROM items AS OF SYSTEM TIME {gen_v1} WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(hist.rows[0].values[0], RdbValue::Text("v1-original".into()));

    // 0ms COW branch: CREATE DATABASE pr_123 TEMPLATE prod
    h.engine
        .execute_statement(&prod, "CREATE DATABASE pr_123 TEMPLATE prod", &[])
        .await
        .unwrap();
    let mut branch_sess = prod.clone();
    branch_sess.database = "pr_123".into();

    // Branch sees prod's v2 row immediately (0ms, zero row copy)
    let b_read = h
        .engine
        .execute_statement(&branch_sess, "SELECT name FROM items WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(
        b_read.rows[0].values[0],
        RdbValue::Text("v2-updated".into())
    );

    // Mutate branch -> prod stays completely isolated!
    h.engine
        .execute_statement(
            &branch_sess,
            "UPDATE items SET name = 'branch-only' WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &branch_sess,
            "INSERT INTO items (id, name) VALUES (2, 'branch-extra')",
            &[],
        )
        .await
        .unwrap();

    let prod_check = h
        .engine
        .execute_statement(&prod, "SELECT id, name FROM items ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(prod_check.rows.len(), 1);
    assert_eq!(
        prod_check.rows[0].values[1],
        RdbValue::Text("v2-updated".into())
    );

    let branch_check = h
        .engine
        .execute_statement(&branch_sess, "SELECT id, name FROM items ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(branch_check.rows.len(), 2);
    assert_eq!(
        branch_check.rows[0].values[1],
        RdbValue::Text("branch-only".into())
    );

    // pg_catalog & information_schema introspection
    let info_tbls = h
        .engine
        .execute_statement(
            &prod,
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(info_tbls.rows.len(), 1);
    assert_eq!(info_tbls.rows[0].values[0], RdbValue::Text("items".into()));

    let pg_cls = h
        .engine
        .execute_statement(
            &prod,
            "SELECT relname FROM pg_catalog.pg_class WHERE relkind = 'r'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(pg_cls.rows[0].values[0], RdbValue::Text("items".into()));

    // Role SCRAM-SHA-256 + GRANT rds_iam metadata
    h.engine
        .execute_statement(
            &prod,
            "CREATE ROLE app_user WITH LOGIN PASSWORD 'super-secret'",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(&prod, "GRANT rds_iam TO app_user", &[])
        .await
        .unwrap();
    let auth_info = h
        .engine
        .get_role_auth_info("default", "app_user")
        .await
        .unwrap();
    assert!(auth_info.can_login);
    assert!(auth_info.has_rds_iam);
    assert!(
        auth_info
            .scram_verifier
            .as_deref()
            .is_some_and(|v| v.starts_with("SCRAM-SHA-256$4096:"))
    );
}

#[tokio::test]
async fn on_conflict_honors_explicit_target_and_rejects_unrelated_or_invalid_targets() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE t (id INT PRIMARY KEY, email TEXT UNIQUE, n INT)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(&s, "CREATE INDEX idx_t_n ON t (n)", &[])
        .await
        .unwrap();

    // Invalid and non-unique targets must be rejected even on an empty table, before any mutation.
    for bad_sql in [
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (missing) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (n) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (n) DO UPDATE SET n = EXCLUDED.n",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (id, email) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (id, id) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT () DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT DO UPDATE SET n = EXCLUDED.n",
    ] {
        let err = h
            .engine
            .execute_statement(&s, bad_sql, &[])
            .await
            .expect_err(bad_sql);
        assert_ne!(
            err.code,
            RdbErrorCode::UniqueViolation,
            "expected target validation error for `{bad_sql}`, got {err:?}"
        );
    }
    let empty_count = h
        .engine
        .execute_statement(&s, "SELECT COUNT(*) FROM t", &[])
        .await
        .unwrap();
    assert_eq!(empty_count.rows[0].values, vec![RdbValue::Int8(0)]);

    // Seed (1, 'a', 10).
    h.engine
        .execute_statement(&s, "INSERT INTO t VALUES (1, 'a', 10)", &[])
        .await
        .unwrap();

    let assert_seed_intact = || async {
        let by_pk = h
            .engine
            .execute_statement(&s, "SELECT id, email, n FROM t WHERE id = 1", &[])
            .await
            .unwrap();
        assert_eq!(by_pk.rows.len(), 1);
        assert_eq!(
            by_pk.rows[0].values,
            vec![
                RdbValue::Int4(1),
                RdbValue::Text("a".into()),
                RdbValue::Int4(10),
            ]
        );
        let by_email = h
            .engine
            .execute_statement(&s, "SELECT id, email, n FROM t WHERE email = 'a'", &[])
            .await
            .unwrap();
        assert_eq!(by_email.rows.len(), 1);
        assert_eq!(by_email.rows[0].values, by_pk.rows[0].values);
        let total = h
            .engine
            .execute_statement(&s, "SELECT COUNT(*) FROM t", &[])
            .await
            .unwrap();
        assert_eq!(total.rows[0].values, vec![RdbValue::Int8(1)]);
    };

    // Unrelated PK collision while targeting (email): both DO UPDATE and DO NOTHING must raise 23505.
    for sql in [
        "INSERT INTO t VALUES (1, 'b', 20) ON CONFLICT (email) DO UPDATE SET n = EXCLUDED.n",
        "INSERT INTO t VALUES (1, 'b', 20) ON CONFLICT (email) DO NOTHING",
    ] {
        let err = h
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .expect_err(sql);
        assert_eq!(err.code, RdbErrorCode::UniqueViolation, "{sql}");
        assert_eq!(err.sqlstate(), "23505", "{sql}");
        assert_seed_intact().await;
    }

    // Reverse case: unrelated unique index collision while targeting (id): both actions raise 23505.
    for sql in [
        "INSERT INTO t VALUES (2, 'a', 20) ON CONFLICT (id) DO UPDATE SET n = EXCLUDED.n",
        "INSERT INTO t VALUES (2, 'a', 20) ON CONFLICT (id) DO NOTHING",
    ] {
        let err = h
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .expect_err(sql);
        assert_eq!(err.code, RdbErrorCode::UniqueViolation, "{sql}");
        assert_eq!(err.sqlstate(), "23505", "{sql}");
        assert_seed_intact().await;
    }

    // Targetless ON CONFLICT DO NOTHING still suppresses both PK and unique index collisions.
    let skip_pk = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO t VALUES (1, 'b', 20) ON CONFLICT DO NOTHING",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(skip_pk.rows_affected, 0);
    let skip_uniq = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO t VALUES (2, 'a', 20) ON CONFLICT DO NOTHING",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(skip_uniq.rows_affected, 0);
    assert_seed_intact().await;

    // Valid targeted DO UPDATE with RETURNING updates the matching row.
    let updated = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO t VALUES (99, 'a', 25)
             ON CONFLICT (email) DO UPDATE SET n = EXCLUDED.n
             RETURNING id, email, n",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(updated.rows_affected, 1);
    assert_eq!(updated.rows.len(), 1);
    assert_eq!(
        updated.rows[0].values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Text("a".into()),
            RdbValue::Int4(25),
        ]
    );

    // Seed second row (2, 'b', 30) and verify secondary violation caused by DO UPDATE rolls back the whole statement.
    h.engine
        .execute_statement(&s, "INSERT INTO t VALUES (2, 'b', 30)", &[])
        .await
        .unwrap();
    let secondary_uniq = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO t VALUES (3, 'c', 40), (1, 'x', 99)
             ON CONFLICT (id) DO UPDATE SET email = 'b'",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(secondary_uniq.code, RdbErrorCode::UniqueViolation);
    assert_eq!(secondary_uniq.sqlstate(), "23505");

    let secondary_pk = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO t VALUES (3, 'c', 40), (99, 'a', 99)
             ON CONFLICT (email) DO UPDATE SET id = 2",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(secondary_pk.code, RdbErrorCode::UniqueViolation);
    assert_eq!(secondary_pk.sqlstate(), "23505");

    let after_rollback = h
        .engine
        .execute_statement(&s, "SELECT id, email, n FROM t ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(after_rollback.rows.len(), 2);
    assert_eq!(
        after_rollback.rows[0].values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Text("a".into()),
            RdbValue::Int4(25),
        ]
    );
    assert_eq!(
        after_rollback.rows[1].values,
        vec![
            RdbValue::Int4(2),
            RdbValue::Text("b".into()),
            RdbValue::Int4(30),
        ]
    );

    // Composite unique target (including reversed column order) + partial target rejection.
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE comp (id INT PRIMARY KEY, tenant INT NOT NULL, code TEXT NOT NULL, v INT, UNIQUE (tenant, code))",
            &[],
        )
        .await
        .unwrap();
    let partial_err = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO comp VALUES (1, 7, 'k', 1) ON CONFLICT (tenant) DO NOTHING",
            &[],
        )
        .await
        .unwrap_err();
    assert_ne!(partial_err.code, RdbErrorCode::UniqueViolation);

    h.engine
        .execute_statement(&s, "INSERT INTO comp VALUES (1, 7, 'k', 1)", &[])
        .await
        .unwrap();
    let comp_upd = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO comp VALUES (9, 7, 'k', 42)
             ON CONFLICT (code, tenant) DO UPDATE SET v = EXCLUDED.v
             RETURNING id, tenant, code, v",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        comp_upd.rows[0].values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Int4(7),
            RdbValue::Text("k".into()),
            RdbValue::Int4(42),
        ]
    );
    let comp_pk_err = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO comp VALUES (1, 7, 'other', 99)
             ON CONFLICT (tenant, code) DO UPDATE SET v = EXCLUDED.v",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(comp_pk_err.code, RdbErrorCode::UniqueViolation);
    assert_eq!(comp_pk_err.sqlstate(), "23505");
    let comp_check = h
        .engine
        .execute_statement(&s, "SELECT id, tenant, code, v FROM comp WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(
        comp_check.rows[0].values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Int4(7),
            RdbValue::Text("k".into()),
            RdbValue::Int4(42),
        ]
    );
}

#[tokio::test]
async fn distinct_sum_and_avg_aggregates_2884() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    // 1. Exact repro from #2884: integer column with (2, 2, 8, NULL)
    h.engine
        .execute_statement(&s, "CREATE TABLE t (id BIGSERIAL PRIMARY KEY, v INT4)", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s, "INSERT INTO t (v) VALUES (2), (2), (8), (NULL)", &[])
        .await
        .unwrap();

    let res = h
        .engine
        .execute_statement(
            &s,
            "SELECT COUNT(DISTINCT v), SUM(DISTINCT v), AVG(DISTINCT v), SUM(v), AVG(v), \
             COUNT(*), COUNT(v), MIN(v), MAX(v) FROM t",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(
        res.rows[0].values,
        vec![
            RdbValue::Int8(2),
            RdbValue::Int8(10),
            RdbValue::Float8(5.0),
            RdbValue::Int8(12),
            RdbValue::Float8(4.0),
            RdbValue::Int8(4),
            RdbValue::Int8(3),
            RdbValue::Int4(2),
            RdbValue::Int4(8),
        ]
    );

    // 2. Repeated values across groups, expression-produced duplicates, mixed aggregates, and HAVING
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE grouped_vals (id BIGSERIAL PRIMARY KEY, grp TEXT NOT NULL, v INT4, f FLOAT8)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO grouped_vals (grp, v, f) VALUES
                ('a', 2, 1.5),
                ('a', 2, 1.5),
                ('a', 8, 4.5),
                ('a', NULL, NULL),
                ('b', 2, 2.5),
                ('b', 3, 2.5),
                ('b', 8, 5.5),
                ('c', 5, 1.0),
                ('c', 5, 1.0)",
            &[],
        )
        .await
        .unwrap();

    let per_group = h
        .engine
        .execute_statement(
            &s,
            "SELECT grp, COUNT(DISTINCT v), SUM(DISTINCT v), AVG(DISTINCT v), SUM(v), AVG(v), \
             SUM(DISTINCT v / 2), AVG(DISTINCT v / 2), SUM(v / 2), \
             SUM(DISTINCT f), AVG(DISTINCT f), SUM(f), AVG(f), MIN(f), MAX(f) \
             FROM grouped_vals GROUP BY grp ORDER BY grp",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(per_group.rows.len(), 3);
    // Group 'a': v = (2, 2, 8, NULL), v/2 = (1, 1, 4, NULL), f = (1.5, 1.5, 4.5, NULL)
    assert_eq!(
        per_group.rows[0].values,
        vec![
            RdbValue::Text("a".into()),
            RdbValue::Int8(2),
            RdbValue::Int8(10),
            RdbValue::Float8(5.0),
            RdbValue::Int8(12),
            RdbValue::Float8(4.0),
            RdbValue::Int8(5),
            RdbValue::Float8(2.5),
            RdbValue::Int8(6),
            RdbValue::Float8(6.0),
            RdbValue::Float8(3.0),
            RdbValue::Float8(7.5),
            RdbValue::Float8(2.5),
            RdbValue::Float8(1.5),
            RdbValue::Float8(4.5),
        ]
    );
    // Group 'b': v = (2, 3, 8) -> repeated 2 and 8 from group 'a' remain distinct within 'b';
    // v/2 = (1, 1, 4) produces expression-level duplicate 1.
    assert_eq!(
        per_group.rows[1].values,
        vec![
            RdbValue::Text("b".into()),
            RdbValue::Int8(3),
            RdbValue::Int8(13),
            RdbValue::Float8(13.0 / 3.0),
            RdbValue::Int8(13),
            RdbValue::Float8(13.0 / 3.0),
            RdbValue::Int8(5),
            RdbValue::Float8(2.5),
            RdbValue::Int8(6),
            RdbValue::Float8(8.0),
            RdbValue::Float8(4.0),
            RdbValue::Float8(10.5),
            RdbValue::Float8(3.5),
            RdbValue::Float8(2.5),
            RdbValue::Float8(5.5),
        ]
    );
    // Group 'c': v = (5, 5) -> SUM(v)=10 but SUM(DISTINCT v)=5.
    assert_eq!(
        per_group.rows[2].values,
        vec![
            RdbValue::Text("c".into()),
            RdbValue::Int8(1),
            RdbValue::Int8(5),
            RdbValue::Float8(5.0),
            RdbValue::Int8(10),
            RdbValue::Float8(5.0),
            RdbValue::Int8(2),
            RdbValue::Float8(2.0),
            RdbValue::Int8(4),
            RdbValue::Float8(1.0),
            RdbValue::Float8(1.0),
            RdbValue::Float8(2.0),
            RdbValue::Float8(1.0),
            RdbValue::Float8(1.0),
            RdbValue::Float8(1.0),
        ]
    );

    // HAVING predicate using SUM(DISTINCT ...) and AVG(DISTINCT ...)
    // Group 'c' has SUM(v) = 10, so only distinct-aware HAVING excludes 'c' while keeping 'a'.
    let having_sum = h
        .engine
        .execute_statement(
            &s,
            "SELECT grp, SUM(DISTINCT v), AVG(DISTINCT v) FROM grouped_vals \
             GROUP BY grp HAVING SUM(DISTINCT v) = 10 AND AVG(DISTINCT v) > 4.5",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(having_sum.rows.len(), 1);
    assert_eq!(
        having_sum.rows[0].values,
        vec![
            RdbValue::Text("a".into()),
            RdbValue::Int8(10),
            RdbValue::Float8(5.0),
        ]
    );

    // SELECT DISTINCT on output rows remains independent of aggregate DISTINCT.
    let outer_distinct = h
        .engine
        .execute_statement(
            &s,
            "SELECT DISTINCT SUM(DISTINCT v / 2) AS s, AVG(DISTINCT v / 2) AS a \
             FROM grouped_vals GROUP BY grp ORDER BY s",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(outer_distinct.rows.len(), 2);
    assert_eq!(
        outer_distinct.rows[0].values,
        vec![RdbValue::Int8(2), RdbValue::Float8(2.0)]
    );
    assert_eq!(
        outer_distinct.rows[1].values,
        vec![RdbValue::Int8(5), RdbValue::Float8(2.5)]
    );

    // 3. NULL-only ungrouped input
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE null_only (id BIGSERIAL PRIMARY KEY, v INT4)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(&s, "INSERT INTO null_only (v) VALUES (NULL), (NULL)", &[])
        .await
        .unwrap();
    let null_res = h
        .engine
        .execute_statement(
            &s,
            "SELECT COUNT(*), COUNT(v), COUNT(DISTINCT v), SUM(v), SUM(DISTINCT v), \
             AVG(v), AVG(DISTINCT v), MIN(v), MAX(v) FROM null_only",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(null_res.rows.len(), 1);
    assert_eq!(
        null_res.rows[0].values,
        vec![
            RdbValue::Int8(2),
            RdbValue::Int8(0),
            RdbValue::Int8(0),
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
        ]
    );

    // 4. Empty ungrouped table
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE empty_vals (id BIGSERIAL PRIMARY KEY, v INT4)",
            &[],
        )
        .await
        .unwrap();
    let empty_res = h
        .engine
        .execute_statement(
            &s,
            "SELECT COUNT(*), COUNT(v), COUNT(DISTINCT v), SUM(v), SUM(DISTINCT v), \
             AVG(v), AVG(DISTINCT v), MIN(v), MAX(v) FROM empty_vals",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(empty_res.rows.len(), 1);
    assert_eq!(
        empty_res.rows[0].values,
        vec![
            RdbValue::Int8(0),
            RdbValue::Int8(0),
            RdbValue::Int8(0),
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
        ]
    );
}

#[tokio::test]
async fn integer_expr_overflow_returns_consistent_sql_errors() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    // 1. Unary negation and ABS at minimum signed boundary for Int2, Int4, Int8.
    for min_val in [
        RdbValue::Int2(i16::MIN),
        RdbValue::Int4(i32::MIN),
        RdbValue::Int8(i64::MIN),
    ] {
        for sql in ["SELECT -$1", "SELECT ABS($1)"] {
            let err = h
                .engine
                .execute_statement(&s, sql, std::slice::from_ref(&min_val))
                .await
                .expect_err("minimum signed integer must fail");
            assert_eq!(err.code, RdbErrorCode::InvalidTextRepresentation);
            assert_eq!(err.message, "integer overflow");
        }
    }

    // Adjacent values preserve result types and exact values; NULL propagates.
    for (input, expected_neg, expected_abs) in [
        (
            RdbValue::Int2(i16::MIN + 1),
            RdbValue::Int2(i16::MAX),
            RdbValue::Int2(i16::MAX),
        ),
        (
            RdbValue::Int2(i16::MAX),
            RdbValue::Int2(i16::MIN + 1),
            RdbValue::Int2(i16::MAX),
        ),
        (
            RdbValue::Int4(i32::MIN + 1),
            RdbValue::Int4(i32::MAX),
            RdbValue::Int4(i32::MAX),
        ),
        (
            RdbValue::Int4(i32::MAX),
            RdbValue::Int4(i32::MIN + 1),
            RdbValue::Int4(i32::MAX),
        ),
        (
            RdbValue::Int8(i64::MIN + 1),
            RdbValue::Int8(i64::MAX),
            RdbValue::Int8(i64::MAX),
        ),
        (
            RdbValue::Int8(i64::MAX),
            RdbValue::Int8(i64::MIN + 1),
            RdbValue::Int8(i64::MAX),
        ),
        (RdbValue::Null, RdbValue::Null, RdbValue::Null),
    ] {
        let neg = h
            .engine
            .execute_statement(&s, "SELECT -$1", std::slice::from_ref(&input))
            .await
            .unwrap();
        assert_eq!(neg.rows[0].values, vec![expected_neg]);

        let abs = h
            .engine
            .execute_statement(&s, "SELECT ABS($1)", std::slice::from_ref(&input))
            .await
            .unwrap();
        assert_eq!(abs.rows[0].values, vec![expected_abs]);
    }

    // 2. BIGINT division and remainder at signed boundary and with zero.
    let div_overflow = h
        .engine
        .execute_statement(
            &s,
            "SELECT $1 / $2",
            &[RdbValue::Int8(i64::MIN), RdbValue::Int8(-1)],
        )
        .await
        .expect_err("i64::MIN / -1 must overflow");
    assert_eq!(div_overflow.code, RdbErrorCode::InvalidTextRepresentation);
    assert_eq!(div_overflow.message, "integer overflow");

    let mod_boundary = h
        .engine
        .execute_statement(
            &s,
            "SELECT $1 % $2",
            &[RdbValue::Int8(i64::MIN), RdbValue::Int8(-1)],
        )
        .await
        .unwrap();
    assert_eq!(mod_boundary.rows[0].values, vec![RdbValue::Int8(0)]);

    for (lhs, rhs, expected_div, expected_mod) in [
        (
            RdbValue::Int8(i64::MIN + 1),
            RdbValue::Int8(-1),
            RdbValue::Int8(i64::MAX),
            RdbValue::Int8(0),
        ),
        (
            RdbValue::Int8(i64::MIN),
            RdbValue::Int8(2),
            RdbValue::Int8(i64::MIN / 2),
            RdbValue::Int8(0),
        ),
        (
            RdbValue::Int8(-7),
            RdbValue::Int8(3),
            RdbValue::Int8(-2),
            RdbValue::Int8(-1),
        ),
        (
            RdbValue::Int8(i64::MIN),
            RdbValue::Null,
            RdbValue::Null,
            RdbValue::Null,
        ),
    ] {
        let div = h
            .engine
            .execute_statement(&s, "SELECT $1 / $2", &[lhs.clone(), rhs.clone()])
            .await
            .unwrap();
        assert_eq!(div.rows[0].values, vec![expected_div]);

        let rem = h
            .engine
            .execute_statement(&s, "SELECT $1 % $2", &[lhs, rhs])
            .await
            .unwrap();
        assert_eq!(rem.rows[0].values, vec![expected_mod]);
    }

    for sql in ["SELECT $1 / $2", "SELECT $1 % $2"] {
        let err = h
            .engine
            .execute_statement(&s, sql, &[RdbValue::Int8(i64::MIN), RdbValue::Int8(0)])
            .await
            .expect_err("division/remainder by zero must fail");
        assert_eq!(err.code, RdbErrorCode::DivisionByZero);
        assert_eq!(err.message, "division by zero");
    }

    // 3. Normal error recovery: following statement succeeds on the same session.
    let after_auto = h
        .engine
        .execute_statement(
            &s,
            "SELECT $1 + $2",
            &[RdbValue::Int8(40), RdbValue::Int8(2)],
        )
        .await
        .unwrap();
    assert_eq!(after_auto.rows[0].values, vec![RdbValue::Int8(42)]);

    let tx = h
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut tx_session = s.clone();
    tx_session.tx_id = Some(tx.tx_id);
    let tx_err = h
        .engine
        .execute_statement(
            &tx_session,
            "SELECT $1 / $2",
            &[RdbValue::Int8(i64::MIN), RdbValue::Int8(-1)],
        )
        .await
        .expect_err("overflow inside transaction must fail");
    assert_eq!(tx_err.code, RdbErrorCode::InvalidTextRepresentation);
    h.engine.rollback_tx(&tx_session, tx.tx_id).await.unwrap();
    let after_rollback = h
        .engine
        .execute_statement(&s, "SELECT ABS($1)", &[RdbValue::Int4(-42)])
        .await
        .unwrap();
    assert_eq!(after_rollback.rows[0].values, vec![RdbValue::Int4(42)]);
}

#[tokio::test]
async fn global_having_without_group_by_2898() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE empty_having (id BIGSERIAL PRIMARY KEY, v INT4)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE multi_having (id BIGSERIAL PRIMARY KEY, v INT4)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO multi_having (v) VALUES (10), (20), (30)",
            &[],
        )
        .await
        .unwrap();

    for from_clause in ["", " FROM empty_having", " FROM multi_having"] {
        let truthy = h
            .engine
            .execute_statement(&s, &format!("SELECT 1 AS x{from_clause} HAVING TRUE"), &[])
            .await
            .unwrap();
        assert_eq!(truthy.rows.len(), 1, "HAVING TRUE with `{from_clause}`");
        assert_eq!(truthy.rows[0].values, vec![RdbValue::Int8(1)]);

        for pred in ["FALSE", "NULL"] {
            let filtered = h
                .engine
                .execute_statement(
                    &s,
                    &format!("SELECT 1 AS x{from_clause} HAVING {pred}"),
                    &[],
                )
                .await
                .unwrap();
            assert!(
                filtered.rows.is_empty(),
                "HAVING {pred} with `{from_clause}` must emit 0 rows"
            );
        }
    }
}

#[tokio::test]
async fn exact_integer_sum_and_avg_aggregates_2898() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    // 1. Repeated BIGINT average exceeding i64::MAX in subtotal, plus DISTINCT & out-of-range SUM.
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE big_vals (id BIGSERIAL PRIMARY KEY, grp TEXT NOT NULL, v BIGINT)",
            &[],
        )
        .await
        .unwrap();

    let quarter_u64: i64 = 1_i64 << 62; // 4611686018427387904
    let rows: &[(&str, Option<i64>)] = &[
        ("rep_pos", Some(quarter_u64)),
        ("rep_pos", Some(quarter_u64)),
        ("rep_pos", Some(quarter_u64)),
        ("rep_pos", None),
        ("rep_neg", Some(i64::MIN)),
        ("rep_neg", Some(i64::MIN)),
        ("pos_cancel", Some(i64::MAX)),
        ("pos_cancel", Some(1)),
        ("pos_cancel", Some(-1)),
        ("pos_cancel_rev", Some(-1)),
        ("pos_cancel_rev", Some(1)),
        ("pos_cancel_rev", Some(i64::MAX)),
        ("neg_cancel", Some(i64::MIN)),
        ("neg_cancel", Some(-1)),
        ("neg_cancel", Some(1)),
        ("neg_cancel_rev", Some(1)),
        ("neg_cancel_rev", Some(-1)),
        ("neg_cancel_rev", Some(i64::MIN)),
    ];
    for &(grp, val) in rows {
        let param = val.map_or(RdbValue::Null, RdbValue::Int8);
        h.engine
            .execute_statement(
                &s,
                "INSERT INTO big_vals (grp, v) VALUES ($1, $2)",
                &[RdbValue::Text(grp.into()), param],
            )
            .await
            .unwrap();
    }

    // Ungrouped repeated BIGINT average (independent of SUM narrowing) and DISTINCT SUM.
    let rep_pos = h
        .engine
        .execute_statement(
            &s,
            "SELECT AVG(v), AVG(DISTINCT v), SUM(DISTINCT v) FROM big_vals WHERE grp = 'rep_pos'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rep_pos.rows.len(), 1);
    assert_eq!(
        rep_pos.rows[0].values,
        vec![
            RdbValue::Float8(quarter_u64 as f64),
            RdbValue::Float8(quarter_u64 as f64),
            RdbValue::Int8(quarter_u64),
        ]
    );

    // Out-of-range positive integer SUM returns a typed overflow error.
    let err_pos = h
        .engine
        .execute_statement(&s, "SELECT SUM(v) FROM big_vals WHERE grp = 'rep_pos'", &[])
        .await
        .unwrap_err();
    assert_eq!(err_pos.code, RdbErrorCode::InvalidTextRepresentation);

    // Negative bound: AVG(i64::MIN, i64::MIN) stays exact and SUM(DISTINCT) fits; SUM overflows.
    let rep_neg = h
        .engine
        .execute_statement(
            &s,
            "SELECT AVG(v), AVG(DISTINCT v), SUM(DISTINCT v) FROM big_vals WHERE grp = 'rep_neg'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rep_neg.rows.len(), 1);
    assert_eq!(
        rep_neg.rows[0].values,
        vec![
            RdbValue::Float8(i64::MIN as f64),
            RdbValue::Float8(i64::MIN as f64),
            RdbValue::Int8(i64::MIN),
        ]
    );
    let err_neg = h
        .engine
        .execute_statement(&s, "SELECT SUM(v) FROM big_vals WHERE grp = 'rep_neg'", &[])
        .await
        .unwrap_err();
    assert_eq!(err_neg.code, RdbErrorCode::InvalidTextRepresentation);

    // Grouped order-independent cancellation back into i64 range (both positive and negative bounds).
    let cancelled = h
        .engine
        .execute_statement(
            &s,
            "SELECT grp, SUM(v), SUM(DISTINCT v), AVG(v), AVG(DISTINCT v) \
             FROM big_vals \
             WHERE grp IN ('pos_cancel', 'pos_cancel_rev', 'neg_cancel', 'neg_cancel_rev') \
             GROUP BY grp ORDER BY grp",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cancelled.rows.len(), 4);
    assert_eq!(
        cancelled.rows[0].values,
        vec![
            RdbValue::Text("neg_cancel".into()),
            RdbValue::Int8(i64::MIN),
            RdbValue::Int8(i64::MIN),
            RdbValue::Float8(i64::MIN as f64 / 3.0),
            RdbValue::Float8(i64::MIN as f64 / 3.0),
        ]
    );
    assert_eq!(
        cancelled.rows[1].values,
        vec![
            RdbValue::Text("neg_cancel_rev".into()),
            RdbValue::Int8(i64::MIN),
            RdbValue::Int8(i64::MIN),
            RdbValue::Float8(i64::MIN as f64 / 3.0),
            RdbValue::Float8(i64::MIN as f64 / 3.0),
        ]
    );
    assert_eq!(
        cancelled.rows[2].values,
        vec![
            RdbValue::Text("pos_cancel".into()),
            RdbValue::Int8(i64::MAX),
            RdbValue::Int8(i64::MAX),
            RdbValue::Float8(i64::MAX as f64 / 3.0),
            RdbValue::Float8(i64::MAX as f64 / 3.0),
        ]
    );
    assert_eq!(
        cancelled.rows[3].values,
        vec![
            RdbValue::Text("pos_cancel_rev".into()),
            RdbValue::Int8(i64::MAX),
            RdbValue::Int8(i64::MAX),
            RdbValue::Float8(i64::MAX as f64 / 3.0),
            RdbValue::Float8(i64::MAX as f64 / 3.0),
        ]
    );

    // Grouped AVG with HAVING over repeated BIGINT groups stays accurate without SUM overflow.
    let grouped_avg = h
        .engine
        .execute_statement(
            &s,
            "SELECT grp, AVG(v), SUM(DISTINCT v) FROM big_vals \
             WHERE grp IN ('rep_pos', 'rep_neg') \
             GROUP BY grp HAVING AVG(v) > 4000000000000000000",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(grouped_avg.rows.len(), 1);
    assert_eq!(
        grouped_avg.rows[0].values,
        vec![
            RdbValue::Text("rep_pos".into()),
            RdbValue::Float8(quarter_u64 as f64),
            RdbValue::Int8(quarter_u64),
        ]
    );

    // Grouped SUM overflows when any group's final sum exceeds i64 range.
    let grouped_err = h
        .engine
        .execute_statement(
            &s,
            "SELECT grp, SUM(v) FROM big_vals WHERE grp IN ('pos_cancel', 'rep_pos') GROUP BY grp",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(grouped_err.code, RdbErrorCode::InvalidTextRepresentation);
}
