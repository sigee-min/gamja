//! End-to-end `crates/rdb` distributed MVCC SQL engine integration test suite.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::RdbHarness;
use RdbValue::{Float8 as F8, Int2 as I2, Int4 as I4, Int8 as I8, Null, Text};
use contracts::rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue};

fn t(s: &str) -> RdbValue {
    Text(s.into())
}

#[tokio::test]
async fn sql_ddl_dml_joins_aggregates_upsert_returning_jsonb_and_copy() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    h.exec(&s, "CREATE TABLE users (id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, dept TEXT NOT NULL, salary INT4 CHECK (salary >= 0), meta JSONB)").await;
    h.exec(&s, "CREATE TABLE orders (id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id), amount INT4 NOT NULL)").await;

    let r = h.exec_p(&s, "INSERT INTO users (email, dept, salary, meta) VALUES ($1, 'eng', 120, '{\"tier\":\"gold\",\"tags\":[\"rust\",\"db\"]}'::jsonb), ('bob@x.io', 'eng', 100, '{\"tier\":\"silver\"}'::jsonb), ('carol@x.io', 'sales', 90, NULL) RETURNING id, email", &[t("alice@x.io")]).await;
    assert_eq!(
        (r.rows.len(), &r.rows[0].values),
        (3, &vec![I8(1), t("alice@x.io")])
    );

    // Constraint violations: UNIQUE (23505), CHECK (23514), FK (23503).
    for (sql, code, state) in [
        (
            "INSERT INTO users (email, dept, salary) VALUES ('alice@x.io', 'eng', 130)",
            RdbErrorCode::UniqueViolation,
            "23505",
        ),
        (
            "INSERT INTO users (email, dept, salary) VALUES ('neg@x.io', 'eng', -5)",
            RdbErrorCode::CheckViolation,
            "23514",
        ),
        (
            "INSERT INTO orders (user_id, amount) VALUES (999, 50)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        ),
    ] {
        let e = h.err(&s, sql).await;
        assert_eq!((e.code, e.sqlstate()), (code, state));
    }

    // ON CONFLICT DO UPDATE + RETURNING, JSONB/CTE/CASE/COALESCE, JOIN/GROUP BY/HAVING.
    let ups = h.exec(&s, "INSERT INTO users (email, dept, salary) VALUES ('alice@x.io', 'eng', 150) ON CONFLICT (email) DO UPDATE SET salary = EXCLUDED.salary RETURNING id, salary").await;
    assert_eq!(ups.rows[0].values[1], I4(150));

    let j = h.exec(&s, "WITH top_eng AS (SELECT email, meta->>'tier' AS tier, COALESCE(salary, 0) AS sal FROM users WHERE dept = 'eng') SELECT email, tier, CASE WHEN sal >= 140 THEN 'senior' ELSE 'mid' END AS lvl FROM top_eng ORDER BY sal DESC").await;
    assert_eq!(
        (j.rows.len(), &j.rows[0].values[1], &j.rows[0].values[2]),
        (2, &t("gold"), &t("senior"))
    );

    h.exec(
        &s,
        "INSERT INTO orders (user_id, amount) VALUES (1, 40), (1, 60), (2, 25)",
    )
    .await;
    let agg = h.exec(&s, "SELECT u.dept, COUNT(*) AS cnt, SUM(o.amount) AS total FROM users u INNER JOIN orders o ON u.id = o.user_id GROUP BY u.dept HAVING SUM(o.amount) > 50").await;
    assert_eq!(
        (agg.rows.len(), &agg.rows[0].values),
        (1, &vec![t("eng"), I8(3), I8(125)])
    );

    // COPY IN & COPY OUT + UPDATE/DELETE RETURNING.
    assert_eq!(
        h.engine
            .copy_in(
                &s,
                "COPY orders (user_id, amount) FROM STDIN WITH (FORMAT csv)",
                b"3,77\n2,33\n"
            )
            .await
            .unwrap()
            .rows_affected,
        2
    );
    assert_eq!(
        h.engine
            .copy_out(
                &s,
                "COPY orders (user_id, amount) TO STDOUT WITH (FORMAT csv)"
            )
            .await
            .unwrap()
            .rows_exported,
        5
    );

    let upd = h
        .exec(
            &s,
            "UPDATE orders SET amount = amount + 10 WHERE user_id = 1 RETURNING amount",
        )
        .await;
    assert_eq!(
        (upd.rows_affected, &upd.rows[0].values, &upd.rows[1].values),
        (2, &vec![I4(50)], &vec![I4(70)])
    );
    let del = h
        .exec(&s, "DELETE FROM orders WHERE user_id = 1 RETURNING amount")
        .await;
    assert_eq!(
        (del.rows_affected, &del.rows[0].values, &del.rows[1].values),
        (2, &vec![I4(50)], &vec![I4(70)])
    );
}

#[tokio::test]
async fn slab_toast_offloads_large_columns_and_releases_on_update_and_delete() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    h.exec(&s, "CREATE TABLE blobs (id INT4 PRIMARY KEY, body TEXT)")
        .await;
    let (big1, big2) = ("X".repeat(12_000), "Y".repeat(10_000));
    h.exec_p(
        &s,
        "INSERT INTO blobs (id, body) VALUES (1, $1)",
        &[Text(big1.clone())],
    )
    .await;
    assert_eq!(h.slab.live_refcounts(), 1);
    assert_eq!(
        h.exec(&s, "SELECT body FROM blobs WHERE id = 1").await.rows[0].values[0],
        Text(big1)
    );
    h.exec_p(
        &s,
        "UPDATE blobs SET body = $1 WHERE id = 1",
        &[Text(big2.clone())],
    )
    .await;
    assert_eq!(h.slab.live_refcounts(), 1);
    assert_eq!(
        h.exec(&s, "SELECT body FROM blobs WHERE id = 1").await.rows[0].values[0],
        Text(big2)
    );
    h.exec(&s, "DELETE FROM blobs WHERE id = 1").await;
    assert_eq!(h.slab.live_refcounts(), 0);
}

#[tokio::test]
async fn interactive_mvcc_savepoint_for_update_and_ssi_40001_conflicts() {
    let h = RdbHarness::new();
    let base = RdbSessionContext::default();
    h.exec(
        &base,
        "CREATE TABLE accounts (id INT4 PRIMARY KEY, bal INT4 NOT NULL)",
    )
    .await;
    h.exec(
        &base,
        "INSERT INTO accounts (id, bal) VALUES (1, 100), (2, 100)",
    )
    .await;

    // 1. SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT.
    let (s1, tx1) = h.begin(&base, RdbIsolationLevel::RepeatableRead).await;
    for stmt in [
        "UPDATE accounts SET bal = 200 WHERE id = 1",
        "SAVEPOINT sp1",
        "UPDATE accounts SET bal = 999 WHERE id = 2",
        "ROLLBACK TO SAVEPOINT sp1",
    ] {
        h.exec(&s1, stmt).await;
    }
    h.engine.commit_tx(&s1, tx1).await.unwrap();
    let after = h
        .exec(&base, "SELECT id, bal FROM accounts ORDER BY id")
        .await;
    assert_eq!(
        (&after.rows[0].values[1], &after.rows[1].values[1]),
        (&I4(200), &I4(100))
    );

    // 2. SELECT ... FOR UPDATE row lock conflict -> 40001.
    let (sl1, tl1) = h.begin(&base, RdbIsolationLevel::ReadCommitted).await;
    let (sl2, tl2) = h.begin(&base, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&sl1, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE")
        .await;
    let e = h
        .err(&sl2, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE")
        .await;
    assert_eq!(
        (e.code, e.sqlstate()),
        (RdbErrorCode::SerializationFailure, "40001")
    );
    h.engine.rollback_tx(&sl1, tl1).await.unwrap();
    h.engine.rollback_tx(&sl2, tl2).await.unwrap();

    // 3. SSI write-skew conflict -> 40001.
    let (sx1, ts1) = h.begin(&base, RdbIsolationLevel::Serializable).await;
    let (sx2, ts2) = h.begin(&base, RdbIsolationLevel::Serializable).await;
    h.exec(&sx1, "SELECT SUM(bal) FROM accounts").await;
    h.exec(&sx2, "SELECT SUM(bal) FROM accounts").await;
    h.exec(&sx1, "UPDATE accounts SET bal = 0 WHERE id = 1")
        .await;
    h.exec(&sx2, "UPDATE accounts SET bal = 0 WHERE id = 2")
        .await;
    h.engine.commit_tx(&sx1, ts1).await.unwrap();
    let skew = h.engine.commit_tx(&sx2, ts2).await.unwrap_err();
    assert_eq!(
        (skew.code, skew.sqlstate()),
        (RdbErrorCode::SerializationFailure, "40001")
    );
}

#[tokio::test]
async fn pgvector_hnsw_and_spfresh_indexes_and_distance_operators() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    h.exec(&s, "CREATE EXTENSION IF NOT EXISTS vector").await;
    h.exec(
        &s,
        "CREATE TABLE embeddings (id INT4 PRIMARY KEY, label TEXT, emb vector(3))",
    )
    .await;
    h.exec(&s, "INSERT INTO embeddings (id, label, emb) VALUES (1, 'east', '[1.0, 0.0, 0.0]'::vector(3)), (2, 'north', '[0.0, 1.0, 0.0]'::vector(3)), (3, 'near-east', '[0.9, 0.1, 0.0]'::vector(3))").await;
    h.exec(
        &s,
        "CREATE INDEX idx_emb_hnsw ON embeddings USING hnsw (emb vector_l2_ops)",
    )
    .await;
    let top2 = h.exec_p(&s, "SELECT id, label, emb <-> $1 AS l2, emb <=> $1 AS cos, emb <#> $1 AS ip FROM embeddings ORDER BY emb <-> $1 LIMIT 2", &[RdbValue::Vector(vec![1.0, 0.0, 0.0])]).await;
    assert_eq!(
        (
            top2.rows.len(),
            &top2.rows[0].values[0],
            &top2.rows[1].values[0]
        ),
        (2, &I4(1), &I4(3))
    );
    h.exec(
        &s,
        "CREATE INDEX idx_emb_spfresh ON embeddings USING spfresh (emb vector_cosine_ops)",
    )
    .await;
    assert_eq!(
        h.exec(
            &s,
            "SELECT id FROM embeddings ORDER BY emb <=> '[0.0, 1.0, 0.0]'::vector(3) LIMIT 1"
        )
        .await
        .rows[0]
            .values[0],
        I4(2)
    );
}

#[tokio::test]
async fn aws_sqs_transactional_outbox_delivers_on_commit_and_drops_on_rollback() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    h.exec(&s, "CREATE EXTENSION IF NOT EXISTS aws_commons")
        .await;
    h.exec(&s, "CREATE EXTENSION IF NOT EXISTS aws_sqs").await;

    let (s_rb, tx_rb) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(
        &s_rb,
        "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'dropped-body')",
    )
    .await;
    assert!(h.sqs.messages().is_empty());
    h.engine.rollback_tx(&s_rb, tx_rb).await.unwrap();
    assert!(h.sqs.messages().is_empty());

    let (s_ok, tx_ok) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&s_ok, "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'committed-body', 'grp-1', 'dedup-1')").await;
    assert!(h.sqs.messages().is_empty());
    h.engine.commit_tx(&s_ok, tx_ok).await.unwrap();
    let sent = h.sqs.messages();
    assert_eq!(
        (
            sent.len(),
            sent[0].message_body.as_str(),
            sent[0].message_group_id.as_deref(),
            sent[0].message_deduplication_id.as_deref()
        ),
        (1, "committed-body", Some("grp-1"), Some("dedup-1"))
    );
}

#[tokio::test]
async fn zero_copy_cow_sql_branching_time_travel_pg_catalog_and_rds_iam_roles() {
    let h = RdbHarness::new();
    let mut prod = RdbSessionContext::default();
    h.exec(&prod, "CREATE DATABASE prod").await;
    prod.database = "prod".into();
    h.exec(&prod, "CREATE TABLE items (id INT4 PRIMARY KEY, name TEXT)")
        .await;
    h.exec(
        &prod,
        "INSERT INTO items (id, name) VALUES (1, 'v1-original')",
    )
    .await;
    let gen_v1 = h.engine.pin_time_travel("rdb/pin_v1").unwrap();
    assert_eq!(gen_v1, h.engine.current_commit_seq());

    h.exec(&prod, "UPDATE items SET name = 'v2-updated' WHERE id = 1")
        .await;
    assert_eq!(
        h.exec(
            &prod,
            &format!("SELECT name FROM items AS OF SYSTEM TIME {gen_v1} WHERE id = 1")
        )
        .await
        .rows[0]
            .values[0],
        t("v1-original")
    );

    h.exec(&prod, "CREATE DATABASE pr_123 TEMPLATE prod").await;
    let mut br = prod.clone();
    br.database = "pr_123".into();
    assert_eq!(
        h.exec(&br, "SELECT name FROM items WHERE id = 1")
            .await
            .rows[0]
            .values[0],
        t("v2-updated")
    );
    h.exec(&br, "UPDATE items SET name = 'branch-only' WHERE id = 1")
        .await;
    h.exec(
        &br,
        "INSERT INTO items (id, name) VALUES (2, 'branch-extra')",
    )
    .await;

    let pc = h
        .exec(&prod, "SELECT id, name FROM items ORDER BY id")
        .await;
    let bc = h.exec(&br, "SELECT id, name FROM items ORDER BY id").await;
    assert_eq!(
        (
            pc.rows.len(),
            &pc.rows[0].values[1],
            bc.rows.len(),
            &bc.rows[0].values[1]
        ),
        (1, &t("v2-updated"), 2, &t("branch-only"))
    );

    assert_eq!(
        h.exec(
            &prod,
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
        )
        .await
        .rows[0]
            .values[0],
        t("items")
    );
    assert_eq!(
        h.exec(
            &prod,
            "SELECT relname FROM pg_catalog.pg_class WHERE relkind = 'r'"
        )
        .await
        .rows[0]
            .values[0],
        t("items")
    );

    h.exec(
        &prod,
        "CREATE ROLE app_user WITH LOGIN PASSWORD 'super-secret'",
    )
    .await;
    h.exec(&prod, "GRANT rds_iam TO app_user").await;
    let auth = h
        .engine
        .get_role_auth_info("default", "app_user")
        .await
        .unwrap();
    assert!(
        auth.can_login
            && auth.has_rds_iam
            && auth
                .scram_verifier
                .as_deref()
                .is_some_and(|v| v.starts_with("SCRAM-SHA-256$4096:"))
    );
}

#[tokio::test]
async fn on_conflict_honors_explicit_target_and_rejects_unrelated_or_invalid_targets() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    h.exec(
        &s,
        "CREATE TABLE t (id INT PRIMARY KEY, email TEXT UNIQUE, n INT)",
    )
    .await;
    h.exec(&s, "CREATE INDEX idx_t_n ON t (n)").await;

    for bad in [
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (missing) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (n) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (n) DO UPDATE SET n = EXCLUDED.n",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (id, email) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT (id, id) DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT () DO NOTHING",
        "INSERT INTO t VALUES (1, 'a', 10) ON CONFLICT DO UPDATE SET n = EXCLUDED.n",
    ] {
        assert_ne!(
            h.err(&s, bad).await.code,
            RdbErrorCode::UniqueViolation,
            "{bad}"
        );
    }
    assert_eq!(
        h.exec(&s, "SELECT COUNT(*) FROM t").await.rows[0].values,
        vec![I8(0)]
    );

    h.exec(&s, "INSERT INTO t VALUES (1, 'a', 10)").await;
    let assert_seed = || async {
        let r = h.exec(&s, "SELECT id, email, n FROM t ORDER BY id").await;
        assert_eq!(
            (r.rows.len(), &r.rows[0].values),
            (1, &vec![I4(1), t("a"), I4(10)])
        );
        assert_eq!(
            h.exec(&s, "SELECT id, email, n FROM t WHERE email = 'a'")
                .await
                .rows[0]
                .values,
            r.rows[0].values
        );
    };

    for sql in [
        "INSERT INTO t VALUES (1, 'b', 20) ON CONFLICT (email) DO UPDATE SET n = EXCLUDED.n",
        "INSERT INTO t VALUES (1, 'b', 20) ON CONFLICT (email) DO NOTHING",
        "INSERT INTO t VALUES (2, 'a', 20) ON CONFLICT (id) DO UPDATE SET n = EXCLUDED.n",
        "INSERT INTO t VALUES (2, 'a', 20) ON CONFLICT (id) DO NOTHING",
    ] {
        let e = h.err(&s, sql).await;
        assert_eq!(
            (e.code, e.sqlstate()),
            (RdbErrorCode::UniqueViolation, "23505"),
            "{sql}"
        );
        assert_seed().await;
    }

    assert_eq!(
        h.exec(
            &s,
            "INSERT INTO t VALUES (1, 'b', 20) ON CONFLICT DO NOTHING"
        )
        .await
        .rows_affected,
        0
    );
    assert_eq!(
        h.exec(
            &s,
            "INSERT INTO t VALUES (2, 'a', 20) ON CONFLICT DO NOTHING"
        )
        .await
        .rows_affected,
        0
    );
    assert_seed().await;

    let upd = h.exec(&s, "INSERT INTO t VALUES (99, 'a', 25) ON CONFLICT (email) DO UPDATE SET n = EXCLUDED.n RETURNING id, email, n").await;
    assert_eq!(
        (upd.rows_affected, &upd.rows[0].values),
        (1, &vec![I4(1), t("a"), I4(25)])
    );

    // Secondary violation caused by DO UPDATE rolls back the whole statement.
    h.exec(&s, "INSERT INTO t VALUES (2, 'b', 30)").await;
    for sql in [
        "INSERT INTO t VALUES (3, 'c', 40), (1, 'x', 99) ON CONFLICT (id) DO UPDATE SET email = 'b'",
        "INSERT INTO t VALUES (3, 'c', 40), (99, 'a', 99) ON CONFLICT (email) DO UPDATE SET id = 2",
    ] {
        let e = h.err(&s, sql).await;
        assert_eq!(
            (e.code, e.sqlstate()),
            (RdbErrorCode::UniqueViolation, "23505")
        );
    }
    let after = h.exec(&s, "SELECT id, email, n FROM t ORDER BY id").await;
    assert_eq!(after.rows.len(), 2);
    assert_eq!(after.rows[0].values, vec![I4(1), t("a"), I4(25)]);
    assert_eq!(after.rows[1].values, vec![I4(2), t("b"), I4(30)]);

    // Composite unique target (reversed column order) + partial target rejection.
    h.exec(&s, "CREATE TABLE comp (id INT PRIMARY KEY, tenant INT NOT NULL, code TEXT NOT NULL, v INT, UNIQUE (tenant, code))").await;
    assert_ne!(
        h.err(
            &s,
            "INSERT INTO comp VALUES (1, 7, 'k', 1) ON CONFLICT (tenant) DO NOTHING"
        )
        .await
        .code,
        RdbErrorCode::UniqueViolation
    );
    h.exec(&s, "INSERT INTO comp VALUES (1, 7, 'k', 1)").await;
    assert_eq!(
        h.exec(&s, "INSERT INTO comp VALUES (9, 7, 'k', 42) ON CONFLICT (code, tenant) DO UPDATE SET v = EXCLUDED.v RETURNING id, tenant, code, v").await.rows[0].values,
        vec![I4(1), I4(7), t("k"), I4(42)]
    );
    assert_eq!(h.err(&s, "INSERT INTO comp VALUES (1, 7, 'other', 99) ON CONFLICT (tenant, code) DO UPDATE SET v = EXCLUDED.v").await.code, RdbErrorCode::UniqueViolation);
    assert_eq!(
        h.exec(&s, "SELECT id, tenant, code, v FROM comp WHERE id = 1")
            .await
            .rows[0]
            .values,
        vec![I4(1), I4(7), t("k"), I4(42)]
    );
}

#[tokio::test]
async fn distinct_sum_and_avg_aggregates_2884() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    h.exec(&s, "CREATE TABLE t (id BIGSERIAL PRIMARY KEY, v INT4)")
        .await;
    h.exec(&s, "INSERT INTO t (v) VALUES (2), (2), (8), (NULL)")
        .await;
    assert_eq!(
        h.exec(&s, "SELECT COUNT(DISTINCT v), SUM(DISTINCT v), AVG(DISTINCT v), SUM(v), AVG(v), COUNT(*), COUNT(v), MIN(v), MAX(v) FROM t").await.rows[0].values,
        vec![I8(2), I8(10), F8(5.0), I8(12), F8(4.0), I8(4), I8(3), I4(2), I4(8)]
    );

    h.exec(
        &s,
        "CREATE TABLE grouped_vals (id BIGSERIAL PRIMARY KEY, grp TEXT NOT NULL, v INT4, f FLOAT8)",
    )
    .await;
    h.exec(&s, "INSERT INTO grouped_vals (grp, v, f) VALUES ('a', 2, 1.5), ('a', 2, 1.5), ('a', 8, 4.5), ('a', NULL, NULL), ('b', 2, 2.5), ('b', 3, 2.5), ('b', 8, 5.5), ('c', 5, 1.0), ('c', 5, 1.0)").await;
    let pg = h.exec(&s, "SELECT grp, COUNT(DISTINCT v), SUM(DISTINCT v), AVG(DISTINCT v), SUM(v), AVG(v), SUM(DISTINCT v / 2), AVG(DISTINCT v / 2), SUM(v / 2), SUM(DISTINCT f), AVG(DISTINCT f), SUM(f), AVG(f), MIN(f), MAX(f) FROM grouped_vals GROUP BY grp ORDER BY grp").await;
    assert_eq!(
        pg.rows[0].values,
        vec![
            t("a"),
            I8(2),
            I8(10),
            F8(5.0),
            I8(12),
            F8(4.0),
            I8(5),
            F8(2.5),
            I8(6),
            F8(6.0),
            F8(3.0),
            F8(7.5),
            F8(2.5),
            F8(1.5),
            F8(4.5)
        ]
    );
    assert_eq!(
        pg.rows[1].values,
        vec![
            t("b"),
            I8(3),
            I8(13),
            F8(13.0 / 3.0),
            I8(13),
            F8(13.0 / 3.0),
            I8(5),
            F8(2.5),
            I8(6),
            F8(8.0),
            F8(4.0),
            F8(10.5),
            F8(3.5),
            F8(2.5),
            F8(5.5)
        ]
    );
    assert_eq!(
        pg.rows[2].values,
        vec![
            t("c"),
            I8(1),
            I8(5),
            F8(5.0),
            I8(10),
            F8(5.0),
            I8(2),
            F8(2.0),
            I8(4),
            F8(1.0),
            F8(1.0),
            F8(2.0),
            F8(1.0),
            F8(1.0),
            F8(1.0)
        ]
    );

    let hv = h.exec(&s, "SELECT grp, SUM(DISTINCT v), AVG(DISTINCT v) FROM grouped_vals GROUP BY grp HAVING SUM(DISTINCT v) = 10 AND AVG(DISTINCT v) > 4.5").await;
    assert_eq!(
        (hv.rows.len(), &hv.rows[0].values),
        (1, &vec![t("a"), I8(10), F8(5.0)])
    );
    let od = h.exec(&s, "SELECT DISTINCT SUM(DISTINCT v / 2) AS s, AVG(DISTINCT v / 2) AS a FROM grouped_vals GROUP BY grp ORDER BY s").await;
    assert_eq!(
        (od.rows.len(), &od.rows[0].values, &od.rows[1].values),
        (2, &vec![I8(2), F8(2.0)], &vec![I8(5), F8(2.5)])
    );

    for (tbl, seed, expected_cnt) in [
        (
            "null_only",
            Some("INSERT INTO null_only (v) VALUES (NULL), (NULL)"),
            2,
        ),
        ("empty_vals", None, 0),
    ] {
        h.exec(
            &s,
            &format!("CREATE TABLE {tbl} (id BIGSERIAL PRIMARY KEY, v INT4)"),
        )
        .await;
        if let Some(ins) = seed {
            h.exec(&s, ins).await;
        }
        assert_eq!(
            h.exec(&s, &format!("SELECT COUNT(*), COUNT(v), COUNT(DISTINCT v), SUM(v), SUM(DISTINCT v), AVG(v), AVG(DISTINCT v), MIN(v), MAX(v) FROM {tbl}")).await.rows[0].values,
            vec![I8(expected_cnt), I8(0), I8(0), Null, Null, Null, Null, Null, Null]
        );
    }
}

#[tokio::test]
async fn integer_expr_overflow_returns_consistent_sql_errors() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    for min_val in [I2(i16::MIN), I4(i32::MIN), I8(i64::MIN)] {
        for sql in ["SELECT -$1", "SELECT ABS($1)"] {
            let e = h.err_p(&s, sql, std::slice::from_ref(&min_val)).await;
            assert_eq!(
                (e.code, e.message.as_str()),
                (RdbErrorCode::InvalidTextRepresentation, "integer overflow")
            );
        }
    }
    for (inp, exp_neg, exp_abs) in [
        (I2(i16::MIN + 1), I2(i16::MAX), I2(i16::MAX)),
        (I2(i16::MAX), I2(i16::MIN + 1), I2(i16::MAX)),
        (I4(i32::MIN + 1), I4(i32::MAX), I4(i32::MAX)),
        (I4(i32::MAX), I4(i32::MIN + 1), I4(i32::MAX)),
        (I8(i64::MIN + 1), I8(i64::MAX), I8(i64::MAX)),
        (I8(i64::MAX), I8(i64::MIN + 1), I8(i64::MAX)),
        (Null, Null, Null),
    ] {
        assert_eq!(
            h.exec_p(&s, "SELECT -$1", std::slice::from_ref(&inp))
                .await
                .rows[0]
                .values,
            vec![exp_neg]
        );
        assert_eq!(
            h.exec_p(&s, "SELECT ABS($1)", std::slice::from_ref(&inp))
                .await
                .rows[0]
                .values,
            vec![exp_abs]
        );
    }

    let div_ov = h.err_p(&s, "SELECT $1 / $2", &[I8(i64::MIN), I8(-1)]).await;
    assert_eq!(
        (div_ov.code, div_ov.message.as_str()),
        (RdbErrorCode::InvalidTextRepresentation, "integer overflow")
    );
    assert_eq!(
        h.exec_p(&s, "SELECT $1 % $2", &[I8(i64::MIN), I8(-1)])
            .await
            .rows[0]
            .values,
        vec![I8(0)]
    );

    for (l, r, ed, em) in [
        (I8(i64::MIN + 1), I8(-1), I8(i64::MAX), I8(0)),
        (I8(i64::MIN), I8(2), I8(i64::MIN / 2), I8(0)),
        (I8(-7), I8(3), I8(-2), I8(-1)),
        (I8(i64::MIN), Null, Null, Null),
    ] {
        assert_eq!(
            h.exec_p(&s, "SELECT $1 / $2", &[l.clone(), r.clone()])
                .await
                .rows[0]
                .values,
            vec![ed]
        );
        assert_eq!(
            h.exec_p(&s, "SELECT $1 % $2", &[l, r]).await.rows[0].values,
            vec![em]
        );
    }
    for sql in ["SELECT $1 / $2", "SELECT $1 % $2"] {
        let e = h.err_p(&s, sql, &[I8(i64::MIN), I8(0)]).await;
        assert_eq!(
            (e.code, e.message.as_str()),
            (RdbErrorCode::DivisionByZero, "division by zero")
        );
    }

    // Recovery on same session and after tx rollback.
    assert_eq!(
        h.exec_p(&s, "SELECT $1 + $2", &[I8(40), I8(2)]).await.rows[0].values,
        vec![I8(42)]
    );
    let (ts, tx) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    assert_eq!(
        h.err_p(&ts, "SELECT $1 / $2", &[I8(i64::MIN), I8(-1)])
            .await
            .code,
        RdbErrorCode::InvalidTextRepresentation
    );
    h.engine.rollback_tx(&ts, tx).await.unwrap();
    assert_eq!(
        h.exec_p(&s, "SELECT ABS($1)", &[I4(-42)]).await.rows[0].values,
        vec![I4(42)]
    );
}

#[tokio::test]
async fn global_having_without_group_by_and_exact_integer_aggregates_2898() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    // Global HAVING without GROUP BY.
    h.exec(
        &s,
        "CREATE TABLE empty_having (id BIGSERIAL PRIMARY KEY, v INT4)",
    )
    .await;
    h.exec(
        &s,
        "CREATE TABLE multi_having (id BIGSERIAL PRIMARY KEY, v INT4)",
    )
    .await;
    h.exec(&s, "INSERT INTO multi_having (v) VALUES (10), (20), (30)")
        .await;
    for from in ["", " FROM empty_having", " FROM multi_having"] {
        assert_eq!(
            h.exec(&s, &format!("SELECT 1 AS x{from} HAVING TRUE"))
                .await
                .rows[0]
                .values,
            vec![I8(1)]
        );
        for pred in ["FALSE", "NULL"] {
            assert!(
                h.exec(&s, &format!("SELECT 1 AS x{from} HAVING {pred}"))
                    .await
                    .rows
                    .is_empty()
            );
        }
    }

    // Exact integer SUM/AVG at i64 boundaries (order-independent cancellation + overflow).
    h.exec(
        &s,
        "CREATE TABLE big_vals (id BIGSERIAL PRIMARY KEY, grp TEXT NOT NULL, v BIGINT)",
    )
    .await;
    let q: i64 = 1_i64 << 62;
    for &(grp, val) in &[
        ("rep_pos", Some(q)),
        ("rep_pos", Some(q)),
        ("rep_pos", Some(q)),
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
    ] {
        h.exec_p(
            &s,
            "INSERT INTO big_vals (grp, v) VALUES ($1, $2)",
            &[t(grp), val.map_or(Null, I8)],
        )
        .await;
    }

    for (grp, v) in [("rep_pos", q), ("rep_neg", i64::MIN)] {
        assert_eq!(
            h.exec(&s, &format!("SELECT AVG(v), AVG(DISTINCT v), SUM(DISTINCT v) FROM big_vals WHERE grp = '{grp}'")).await.rows[0].values,
            vec![F8(v as f64), F8(v as f64), I8(v)]
        );
        assert_eq!(
            h.err(
                &s,
                &format!("SELECT SUM(v) FROM big_vals WHERE grp = '{grp}'")
            )
            .await
            .code,
            RdbErrorCode::InvalidTextRepresentation
        );
    }

    let c = h.exec(&s, "SELECT grp, SUM(v), SUM(DISTINCT v), AVG(v), AVG(DISTINCT v) FROM big_vals WHERE grp IN ('pos_cancel', 'pos_cancel_rev', 'neg_cancel', 'neg_cancel_rev') GROUP BY grp ORDER BY grp").await;
    for (i, (grp, v)) in [
        ("neg_cancel", i64::MIN),
        ("neg_cancel_rev", i64::MIN),
        ("pos_cancel", i64::MAX),
        ("pos_cancel_rev", i64::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            c.rows[i].values,
            vec![t(grp), I8(v), I8(v), F8(v as f64 / 3.0), F8(v as f64 / 3.0)]
        );
    }
    let ga = h.exec(&s, "SELECT grp, AVG(v), SUM(DISTINCT v) FROM big_vals WHERE grp IN ('rep_pos', 'rep_neg') GROUP BY grp HAVING AVG(v) > 4000000000000000000").await;
    assert_eq!(
        (ga.rows.len(), &ga.rows[0].values),
        (1, &vec![t("rep_pos"), F8(q as f64), I8(q)])
    );
    assert_eq!(
        h.err(
            &s,
            "SELECT grp, SUM(v) FROM big_vals WHERE grp IN ('pos_cancel', 'rep_pos') GROUP BY grp"
        )
        .await
        .code,
        RdbErrorCode::InvalidTextRepresentation
    );
}
