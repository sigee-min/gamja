//! End-to-end `crates/rdb` distributed MVCC SQL engine integration test suite.
//!
//! Organized into acyclic inline domain modules that depend only on `crate::support`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod tx_and_recovery {
    use crate::support::{RdbHarness, t};
    use RdbValue::{Int4 as I4, Text};
    use contracts::rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue};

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
        h.assert_err_state(
            &sl2,
            "SELECT * FROM accounts WHERE id = 1 FOR UPDATE",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        h.engine.rollback_tx(&sl1, tl1).await.unwrap();
        h.engine.rollback_tx(&sl2, tl2).await.unwrap();

        // 2b. Locking joins protect contributing physical rows on both sides.
        let (rc, ser) = (
            RdbIsolationLevel::ReadCommitted,
            RdbErrorCode::SerializationFailure,
        );
        for q in "CREATE TABLE a(id INT PRIMARY KEY,k INT);CREATE TABLE b(id INT PRIMARY KEY,aid INT,k INT);INSERT INTO a VALUES(1,10),(2,20);INSERT INTO b VALUES(10,1,10),(11,1,10),(20,2,20)".split(';') { h.exec(&base, q).await; }
        for (i, (q, held, free)) in [
            ("b ON b.id=a.k WHERE a.id=1 FOR UPDATE", "a1 b10", "a2 b11 b20"),
            ("b ON b.aid=a.id WHERE b.k=10 FOR UPDATE", "a1 b10 b11", "a2 b20"),
            ("b ON b.id=a.k WHERE a.id=1 FOR SHARE", "a1 b10", "a2 b20"),
            ("b ON b.aid=a.id JOIN a c ON c.id=b.aid WHERE a.id=1 ORDER BY b.id LIMIT 1 FOR UPDATE", "a1 b10", "a2 b11 b20"),
        ].into_iter().enumerate() {
            let (sa, ta) = h.begin(&base, rc).await;
            let (sb, tb) = h.begin(&base, rc).await;
            h.exec(&sa, &format!("SELECT a.id FROM a JOIN {q}")).await;
            let (shared, clash) = (q.ends_with("SHARE"), if q.ends_with("SHARE") || i % 2 == 1 { "UPDATE" } else { "SHARE" });
            for r in held.split(' ') {
                let p = format!("SELECT 1 FROM {} WHERE id={}", &r[..1], &r[1..]);
                h.assert_err_state(&sb, &format!("{p} FOR {clash}"), ser, "40001").await;
                if shared { h.exec(&sb, &format!("{p} FOR SHARE")).await; }
            }
            for r in free.split(' ') { h.exec(&sb, &format!("SELECT 1 FROM {} WHERE id={} FOR UPDATE", &r[..1], &r[1..])).await; }
            if i % 2 == 0 { h.engine.rollback_tx(&sa, ta).await.unwrap(); } else { h.engine.commit_tx(&sa, ta).await.unwrap(); }
            h.engine.rollback_tx(&sb, tb).await.unwrap();
            let (sc, tc) = h.begin(&base, rc).await;
            for r in held.split(' ') { h.exec(&sc, &format!("SELECT 1 FROM {} WHERE id={} FOR UPDATE", &r[..1], &r[1..])).await; }
            h.engine.rollback_tx(&sc, tc).await.unwrap();
        }
        let (sx, tx) = h.begin(&base, rc).await;
        for bad in [
            "a.id FROM a LEFT JOIN b ON b.aid=a.id FOR UPDATE",
            "a.id FROM a RIGHT JOIN b ON b.aid=a.id FOR SHARE",
            "a.id FROM a JOIN b ON b.aid=a.id GROUP BY a.id FOR UPDATE",
            "DISTINCT a.id FROM a JOIN b ON b.aid=a.id FOR UPDATE",
        ] {
            h.assert_err_state(
                &sx,
                &format!("SELECT {bad}"),
                RdbErrorCode::FeatureNotSupported,
                "0A000",
            )
            .await;
        }
        h.engine.rollback_tx(&sx, tx).await.unwrap();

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
        let mut prod_snap = prod.clone();
        prod_snap.as_of = Some(contracts::branch::AsOfPoint::Generation(gen_v1));
        for (sess, sql) in [
            (
                &prod,
                format!(
                    "WITH hist AS (SELECT name FROM items AS OF SYSTEM TIME {gen_v1} WHERE id = 1) SELECT name FROM hist"
                ),
            ),
            (
                &prod_snap,
                "WITH q AS (SELECT name FROM items WHERE id = 1) SELECT name FROM q".into(),
            ),
        ] {
            assert_eq!(h.exec(sess, &sql).await.rows[0].values[0], t("v1-original"));
        }
        for sql in [
            "SELECT table_name FROM information_schema.tables AS OF SYSTEM TIME 'bogus'",
            "WITH q AS (SELECT 1 AS n) SELECT n FROM q AS OF SYSTEM TIME 1",
            "WITH q AS (SELECT 1 AS n) SELECT a.n FROM q a AS OF SYSTEM TIME 1",
            "WITH q AS (SELECT 1 AS n) SELECT i.id FROM items i JOIN q AS OF SYSTEM TIME 1 ON q.n = i.id",
            "SELECT i.id FROM items i JOIN information_schema.tables t AS OF SYSTEM TIME 'bogus' ON t.table_name = 'items'",
        ] {
            h.assert_err_state(&prod, sql, RdbErrorCode::FeatureNotSupported, "0A000")
                .await;
        }
        let seq0 = h.engine.current_commit_seq();
        let items_sql = "SELECT id, name FROM items ORDER BY id";
        let rows0 = h.rows(&prod, items_sql).await;
        for sql in [
            "SELECT * FROM wave37_missing",
            "SELECT * FROM public.wave37_missing",
            "SELECT * FROM pg_catalog.wave37_missing",
            "SELECT * FROM public.pg_class",
            "WITH q AS (SELECT 1 AS n) SELECT * FROM public.q",
        ] {
            let u = RdbErrorCode::UndefinedTable;
            let sel = h.assert_err_state(&prod, sql, u, "42P01").await;
            let esql = format!("EXPLAIN {sql}");
            let exp = h.assert_err_state(&prod, &esql, u, "42P01").await;
            assert_eq!(exp.message, sel.message, "{esql}");
        }
        for (sql, want) in [
            ("SELECT 1", "GamjaRdbPlan:"),
            ("SELECT name FROM items WHERE id = 1", "PkPoint on items"),
            ("WITH q AS (SELECT 1 AS n) SELECT n FROM q", "GamjaRdbPlan:"),
            ("SELECT relname FROM pg_catalog.pg_class", "GamjaRdbPlan:"),
            ("SELECT relname FROM pg_class", "GamjaRdbPlan:"),
            (
                "SELECT table_name FROM information_schema.tables",
                "GamjaRdbPlan:",
            ),
            (
                "INSERT INTO items (id, name) VALUES (99, 'nope')",
                "GamjaRdbPlan:",
            ),
        ] {
            let plan = h.explain(&prod, sql).await;
            assert!(plan.contains(want), "EXPLAIN {sql}: {plan}");
        }
        let cte = "WITH items AS (SELECT 1 AS n) SELECT n FROM items";
        let plan = h.explain(&prod, cte).await;
        assert!(!plan.contains(" on items"), "EXPLAIN {cte}: {plan}");
        assert_eq!(h.engine.current_commit_seq(), seq0);
        assert_eq!(h.rows(&prod, items_sql).await, rows0);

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
}

mod query_and_agg {
    use crate::support::{RdbHarness, col_names, row_values, t};
    use RdbValue::{Int4 as I4, Int8 as I8, Null};
    use contracts::rdb::{RdbErrorCode, RdbPort, RdbSessionContext, RdbValue};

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

        // Nested WITH: shadowing, earlier siblings, outer restore, no leakage, 42712.
        let s1 = "WITH q AS (SELECT 1 AS n), r AS (WITH q AS (SELECT 2 AS n) SELECT n FROM q) SELECT n FROM r";
        let s2 = "WITH r AS (WITH a AS (SELECT 3 AS n), b AS (SELECT n + 1 AS n FROM a) SELECT n FROM b) SELECT n FROM r";
        let s3 = "WITH q AS (SELECT 1 AS n), r AS (WITH q AS (SELECT 2 AS n) SELECT n FROM q) SELECT q.n, r.n FROM q CROSS JOIN r";
        let s4 = "WITH q AS (SELECT 1 AS n), r AS (WITH q AS (SELECT n + 10 AS n FROM q) SELECT n FROM q) SELECT q.n, r.n FROM q CROSS JOIN r";
        for (sql, want) in [
            (s1, vec![I8(2)]),
            (s2, vec![I8(4)]),
            (s3, vec![I8(1), I8(2)]),
            (s4, vec![I8(1), I8(11)]),
        ] {
            assert_eq!(h.exec(&s, sql).await.rows[0].values, want, "{sql}");
        }
        let e1 = "WITH q AS (SELECT 1 / 0 AS n), q AS (SELECT 2 AS n) SELECT n FROM q";
        let e2 = "WITH r AS (WITH q AS (SELECT 1 / 0 AS n), Q AS (SELECT 2 AS n) SELECT n FROM q) SELECT n FROM r";
        let e3 = "WITH r AS (WITH inner_only AS (SELECT 1 AS n) SELECT n FROM inner_only) SELECT n FROM inner_only";
        let e4 = "WITH q AS (SELECT 1 AS n), r AS (WITH q AS (SELECT 1 / 0 AS n) SELECT n FROM q) SELECT n FROM r";
        for (sql, st) in [(e1, "42712"), (e2, "42712"), (e3, "42P01"), (e4, "22012")] {
            assert_eq!(h.err(&s, sql).await.sqlstate(), st, "{sql}");
        }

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
        // RETURNING binds schema/aliases/wildcards before writes; keeps types on 0 rows/NULL.
        let am = &[("amount", 23)][..];
        let all = &[("id", 20), ("user_id", 20), ("amount", 23)][..];
        let d9 = "DELETE FROM orders WHERE user_id=999 RETURNING";
        let d0 = "DELETE FROM orders AS o WHERE user_id=999 RETURNING o.*";
        let u9 = "UPDATE orders AS o SET amount=amount WHERE user_id=999 RETURNING";
        let i0 = "INSERT INTO users(email,dept,salary) VALUES('alice@x.io','eng',1) ON CONFLICT(email) DO NOTHING RETURNING id,email";
        let u1 = "UPDATE users SET meta=NULL WHERE email='carol@x.io' RETURNING id,meta";
        let v8 = &[("v", 20)][..];
        let us = "UPDATE users SET salary";
        for (sql, want) in [
            (format!("{u9} amount"), Ok((am, 0))),
            (format!("{d9} amount"), Ok((am, 0))),
            (i0.into(), Ok((&[("id", 20), ("email", 25)][..], 0))),
            (format!("{u9} o.amount AS amt"), Ok((&[("amt", 23)][..], 0))),
            (d0.into(), Ok((all, 0))),
            (format!("{d9} missing"), Err("42703")),
            (format!("{d9} bad.*"), Err("42P01")),
            (u1.into(), Ok((&[("id", 20), ("meta", 3802)][..], 1))),
            (
                format!("{us}=salary WHERE false RETURNING salary::bigint AS v"),
                Ok((v8, 0)),
            ),
            (
                format!("{us}=NULL WHERE email='carol@x.io' RETURNING salary::bigint AS v"),
                Ok((v8, 1)),
            ),
            (
                format!("{us}=salary WHERE email='bob@x.io' RETURNING salary::bigint AS v"),
                Ok((v8, 1)),
            ),
            ("SELECT NULL::bigint AS v".into(), Ok((v8, 1))),
            ("SELECT (NULL::int4)::bigint AS v".into(), Ok((v8, 1))),
            ("SELECT (1::int4)::bigint AS v".into(), Ok((v8, 1))),
            (
                format!("{us}=1 WHERE email='bob@x.io' RETURNING missing::bigint AS v"),
                Err("42703"),
            ),
            (
                "SELECT missing.*, COUNT(*) FROM orders WHERE false".into(),
                Err("42P01"),
            ),
            (
                "SELECT missing.*, COUNT(*) FROM orders".into(),
                Err("42P01"),
            ),
            (
                "SELECT missing, COUNT(*) FROM orders WHERE false GROUP BY amount".into(),
                Err("42703"),
            ),
            (
                "SELECT amount, NULL::bigint AS v FROM orders WHERE false GROUP BY amount".into(),
                Ok((&[("amount", 23), ("v", 20)][..], 0)),
            ),
            (
                "SELECT amount, NULL::bigint AS v FROM orders GROUP BY amount".into(),
                Ok((&[("amount", 23), ("v", 20)][..], 3)),
            ),
            (
                "SELECT o.*, COUNT(*) FROM orders AS o GROUP BY o.id, o.user_id, o.amount".into(),
                Ok((
                    &[("id", 20), ("user_id", 20), ("amount", 23), ("count", 20)][..],
                    3,
                )),
            ),
        ] {
            match (h.engine.execute_statement(&s, &sql, &[]).await, want) {
                (Ok(r), Ok((c, n))) => {
                    let g: Vec<_> = r.columns.iter().map(|x| (&*x.name, x.type_oid)).collect();
                    assert_eq!(g, c, "{sql}");
                    assert!(
                        r.columns
                            .iter()
                            .all(|x| x.col_type.pg_type_oid() == x.type_oid),
                        "{sql}"
                    );
                    assert_eq!((r.rows.len(), r.rows_affected), (n, n as u64), "{sql}");
                }
                (Err(e), Err(st)) => assert_eq!(e.sqlstate(), st, "{sql}"),
                (r, w) => panic!("{sql}: {r:?} != {w:?}"),
            }
        }
        assert_eq!(
            h.exec(&s, "SELECT salary FROM users WHERE email='bob@x.io'")
                .await
                .rows[0]
                .values,
            vec![I4(100)]
        );

        // Explicit NULL (literal, bound parameter, expression) must not allocate a sequence value.
        for (tbl, col_def) in [
            ("serial_null_t", "id SERIAL PRIMARY KEY"),
            (
                "ident_null_t",
                "id INT4 GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
            ),
        ] {
            h.exec(&s, &format!("CREATE TABLE {tbl} ({col_def}, label TEXT)"))
                .await;
            for (sql, params) in [
                (
                    format!("INSERT INTO {tbl} (id, label) VALUES (NULL, 'x') RETURNING id"),
                    vec![],
                ),
                (
                    format!("INSERT INTO {tbl} (id, label) VALUES ($1, 'p') RETURNING id"),
                    vec![Null],
                ),
                (
                    format!(
                        "INSERT INTO {tbl} (id, label) VALUES (NULLIF(1, 1), 'e') RETURNING id"
                    ),
                    vec![],
                ),
            ] {
                let e = h.err_p(&s, &sql, &params).await;
                assert_eq!(
                    (e.code, e.sqlstate()),
                    (RdbErrorCode::NotNullViolation, "23502"),
                    "{sql}"
                );
            }
            let cnt = h.exec(&s, &format!("SELECT COUNT(*) FROM {tbl}")).await;
            assert_eq!(cnt.rows[0].values[0], I8(0), "{tbl}");
            let ins = h
                .exec(
                    &s,
                    &format!("INSERT INTO {tbl} (label) VALUES ('ok') RETURNING id"),
                )
                .await;
            assert_eq!(ins.rows[0].values[0], I4(1), "{tbl}");
        }

        // Repeated write targets (case-insensitive) must be rejected before evaluation or row scanning.
        h.exec(&s, "CREATE TABLE dup_target_t (id INT PRIMARY KEY, v INT)")
            .await;
        for sql in [
            "INSERT INTO dup_target_t (id, v, v) VALUES (1, 10, 20)",
            "INSERT INTO dup_target_t (id, v, V) VALUES (1 / 0, 10, 20)",
            "INSERT INTO dup_target_t (id, v) VALUES (1 / 0, 10) ON CONFLICT (id) DO UPDATE SET v = 20, V = 30",
            "UPDATE dup_target_t SET v = 10, v = 20 WHERE 1 / 0 = 1",
        ] {
            h.assert_err_state(&s, sql, RdbErrorCode::SyntaxError, "42601")
                .await;
        }
        let rows = h
            .exec(&s, "SELECT id, v FROM dup_target_t ORDER BY id")
            .await;
        assert!(rows.rows.is_empty(), "rejected writes on empty table");

        h.exec(&s, "INSERT INTO dup_target_t (id, v) VALUES (1, 10)")
            .await;
        h.exec(
            &s,
            "INSERT INTO dup_target_t (id, v) VALUES (1, 99) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v, id = 1",
        )
        .await;
        for sql in [
            "UPDATE dup_target_t SET v = 10, V = 20 WHERE id = 1",
            "UPDATE dup_target_t SET v = 10, v = 20 WHERE id = 999",
            "INSERT INTO dup_target_t (id, v) VALUES (1, 50) ON CONFLICT (id) DO UPDATE SET v = 20, v = 30",
        ] {
            h.assert_err_state(&s, sql, RdbErrorCode::SyntaxError, "42601")
                .await;
        }
        let rows = h
            .exec(&s, "SELECT id, v FROM dup_target_t ORDER BY id")
            .await;
        assert_eq!(
            rows.rows.iter().map(|r| &r.values).collect::<Vec<_>>(),
            vec![&vec![I4(1), I4(99)]]
        );

        // Non-boolean predicates fail with 42804; TRUE/FALSE/NULL controls keep SQL semantics.
        h.exec_all(&s, &["INSERT INTO dup_target_t (id, v) VALUES (2, 10)", "CREATE TABLE pc (id INT PRIMARY KEY, CHECK (CASE WHEN id = 1 THEN TRUE WHEN id = 2 THEN FALSE WHEN id = 3 THEN NULL ELSE id END))"]).await;
        for sql in [
            "SELECT 1 WHERE 1",
            "SELECT id FROM dup_target_t WHERE 1",
            "SELECT a.id FROM dup_target_t a JOIN dup_target_t b ON 1",
            "SELECT COUNT(*) FROM dup_target_t HAVING 1",
            "UPDATE dup_target_t SET v = 0 WHERE CASE WHEN id = 1 THEN TRUE ELSE 1 END",
            "DELETE FROM dup_target_t WHERE CASE WHEN id = 1 THEN TRUE ELSE 1 END",
            "INSERT INTO pc VALUES (4)",
        ] {
            h.assert_err_state(&s, sql, RdbErrorCode::DatatypeMismatch, "42804")
                .await;
        }
        assert_eq!(
            h.err(&s, "INSERT INTO pc VALUES (2)").await.sqlstate(),
            "23514"
        );
        for (sql, n) in [
            ("SELECT 1 WHERE TRUE", 1),
            ("SELECT 1 WHERE FALSE", 0),
            ("SELECT 1 WHERE NULL", 0),
            (
                "SELECT 1 FROM dup_target_t a JOIN dup_target_t b ON TRUE",
                4,
            ),
            (
                "SELECT 1 FROM dup_target_t a JOIN dup_target_t b ON FALSE",
                0,
            ),
            (
                "SELECT 1 FROM dup_target_t a JOIN dup_target_t b ON NULL",
                0,
            ),
            ("SELECT COUNT(*) FROM dup_target_t HAVING TRUE", 1),
            ("SELECT COUNT(*) FROM dup_target_t HAVING FALSE", 0),
            ("SELECT COUNT(*) FROM dup_target_t HAVING NULL", 0),
            ("UPDATE dup_target_t SET v = 0 WHERE FALSE", 0),
            ("DELETE FROM dup_target_t WHERE NULL", 0),
            ("INSERT INTO pc VALUES (1), (3)", 0),
        ] {
            assert_eq!(h.rows(&s, sql).await.len(), n, "{sql}");
        }
        assert_eq!(
            h.rows(&s, "SELECT id, v FROM dup_target_t ORDER BY id")
                .await,
            vec![vec![I4(1), I4(99)], vec![I4(2), I4(10)]]
        );
        assert_eq!(
            h.rows(&s, "SELECT id FROM pc ORDER BY id").await,
            vec![vec![I4(1)], vec![I4(3)]]
        );

        // UUID casts validate paired braces and single hyphens between 4-hex-digit groups.
        let want_u = RdbValue::Uuid([
            0xa0, 0xee, 0xbc, 0x99, 0x9c, 0x0b, 0x4e, 0xf8, 0xbb, 0x6d, 0x6b, 0xb9, 0xbd, 0x38,
            0x0a, 0x11,
        ]);
        for (v, ok) in [
            ("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", true),
            ("a0eebc999c0b4ef8bb6d6bb9bd380a11", true),
            ("A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11", true),
            ("  {a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}  ", true),
            ("{a0ee-bc99-9c0b4ef8-bb6d6bb9-bd380a11}", true),
            ("-a0eebc999c0b4ef8bb6d6bb9bd380a11", false),
            ("a0eebc999c0b4ef8bb6d6bb9bd380a11-", false),
            ("a0eebc99--9c0b-4ef8-bb6d-6bb9bd380a11", false),
            ("a0eebc-999c0b4ef8bb6d6bb9bd380a11", false),
            ("{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", false),
            ("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}", false),
            ("{{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}}", false),
            ("{ a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11 }", false),
            ("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a1g", false),
            ("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a1", false),
        ] {
            for q in [
                format!("SELECT '{v}'::uuid"),
                format!("SELECT CAST('{v}' AS UUID)"),
            ] {
                if ok {
                    assert_eq!(h.exec(&s, &q).await.rows[0].values[0], want_u, "{q}");
                } else {
                    assert_eq!(h.err(&s, &q).await.sqlstate(), "22P02", "{q}");
                }
            }
        }
        assert_eq!(
            h.exec(&s, "SELECT ('{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}'::uuid)::uuid::text, NULL::uuid, CAST(NULL AS UUID)").await.rows[0].values,
            vec![t("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), Null, Null]
        );
        // Integer, text, and numeric casts return 22003 on overflow; malformed/fractional stay 22P02.
        for (src, val, target, want) in [
            ("bigint", "32768", "smallint", Err("22003")),
            ("bigint", "-32769", "smallint", Err("22003")),
            ("integer", "32768", "smallint", Err("22003")),
            ("bigint", "2147483648", "integer", Err("22003")),
            ("bigint", "-2147483649", "integer", Err("22003")),
            ("bigint", "32767", "smallint", Ok(RdbValue::Int2(32767))),
            ("bigint", "-32768", "smallint", Ok(RdbValue::Int2(-32768))),
            ("bigint", "2147483647", "integer", Ok(I4(2147483647))),
            ("bigint", "-2147483648", "integer", Ok(I4(-2147483648))),
            ("bigint", "NULL", "smallint", Ok(Null)),
            ("bigint", "NULL", "integer", Ok(Null)),
            ("text", "'abc'", "smallint", Err("22P02")),
            ("text", "'abc'", "integer", Err("22P02")),
            ("text", "'32768'", "smallint", Err("22003")),
            ("text", "' +32768 '", "smallint", Err("22003")),
            ("text", "'-32769'", "smallint", Err("22003")),
            ("text", "'2147483648'", "integer", Err("22003")),
            ("text", "'-2147483649'", "integer", Err("22003")),
            ("text", "'9223372036854775808'", "bigint", Err("22003")),
            ("text", "'-9223372036854775809'", "bigint", Err("22003")),
            ("text", "' +32767 '", "smallint", Ok(RdbValue::Int2(32767))),
            ("text", "'-32768'", "smallint", Ok(RdbValue::Int2(-32768))),
            ("text", "'2147483647'", "integer", Ok(I4(2147483647))),
            ("text", "'-2147483648'", "integer", Ok(I4(-2147483648))),
            ("text", "'9223372036854775807'", "bigint", Ok(I8(i64::MAX))),
            ("text", "'-9223372036854775808'", "bigint", Ok(I8(i64::MIN))),
            ("text", "'99999999999999999999a'", "bigint", Err("22P02")),
            ("text", "'-99999999999999999999a'", "smallint", Err("22P02")),
            ("text", "'+'", "integer", Err("22P02")),
            ("text", "'1.0'", "integer", Err("22P02")),
            ("text", "''", "smallint", Err("22P02")),
            ("text", "NULL", "bigint", Ok(Null)),
            ("numeric", "'32768'", "smallint", Err("22003")),
            ("numeric", "' +32768 '", "smallint", Err("22003")),
            ("numeric", "'-32769'", "smallint", Err("22003")),
            ("numeric", "'2147483648'", "integer", Err("22003")),
            ("numeric", "'-2147483649'", "integer", Err("22003")),
            ("numeric", "'9223372036854775808'", "bigint", Err("22003")),
            ("numeric", "'-9223372036854775809'", "bigint", Err("22003")),
            (
                "numeric",
                "' +32767 '",
                "smallint",
                Ok(RdbValue::Int2(32767)),
            ),
            (
                "numeric",
                "'-32768'",
                "smallint",
                Ok(RdbValue::Int2(-32768)),
            ),
            ("numeric", "'2147483647'", "integer", Ok(I4(2147483647))),
            ("numeric", "'-2147483648'", "integer", Ok(I4(-2147483648))),
            (
                "numeric",
                "'9223372036854775807'",
                "bigint",
                Ok(I8(i64::MAX)),
            ),
            (
                "numeric",
                "'-9223372036854775808'",
                "bigint",
                Ok(I8(i64::MIN)),
            ),
            ("numeric", "'1.75'", "integer", Err("22P02")),
            ("numeric", "'1.0'", "integer", Err("22P02")),
            ("numeric", "NULL", "bigint", Ok(Null)),
        ] {
            for q in [
                format!("SELECT CAST(CAST({val} AS {src}) AS {target})"),
                format!("SELECT ({val}::{src})::{target}"),
            ] {
                match want {
                    Ok(ref v) => assert_eq!(h.exec(&s, &q).await.rows[0].values[0], *v, "{q}"),
                    Err(code) => assert_eq!(h.err(&s, &q).await.sqlstate(), code, "{q}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn aggregates_inside_scalar_expressions_in_select_and_having() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        h.exec(&s, "CREATE TABLE orders (amount INT)").await;

        // Empty global group.
        for (sql, expected) in [
            (
                "SELECT COALESCE(SUM(amount), 0) FROM orders",
                vec![vec![I8(0)]],
            ),
            (
                "SELECT CAST(COUNT(*) AS TEXT) FROM orders",
                vec![vec![t("0")]],
            ),
            ("SELECT -SUM(amount) FROM orders", vec![vec![Null]]),
            (
                "SELECT CASE WHEN COUNT(*) = 0 THEN 0 ELSE SUM(amount) / 0 END FROM orders",
                vec![vec![I8(0)]],
            ),
            (
                "SELECT COALESCE(SUM(amount), 0) FROM orders HAVING SUM(amount) IS NOT NULL",
                vec![],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "empty: {sql}");
        }

        // All-NULL global group.
        h.exec(&s, "INSERT INTO orders (amount) VALUES (NULL), (NULL)")
            .await;
        for (sql, expected) in [
            (
                "SELECT COALESCE(SUM(amount), 0) FROM orders",
                vec![vec![I8(0)]],
            ),
            (
                "SELECT CAST(COUNT(*) AS TEXT) FROM orders",
                vec![vec![t("2")]],
            ),
            ("SELECT -SUM(amount) FROM orders", vec![vec![Null]]),
            (
                "SELECT COALESCE(SUM(amount), 0) FROM orders HAVING SUM(amount) IS NOT NULL",
                vec![],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "all-null: {sql}");
        }

        // Populated orders(amount INT) with 10 and 20.
        h.exec(&s, "DELETE FROM orders").await;
        h.exec(&s, "INSERT INTO orders (amount) VALUES (10), (20)")
            .await;
        for (sql, expected) in [
            (
                "SELECT COALESCE(SUM(amount), 0) FROM orders",
                vec![vec![I8(30)]],
            ),
            (
                "SELECT COALESCE(SUM(amount), 1 / 0) FROM orders",
                vec![vec![I8(30)]],
            ),
            (
                "SELECT CAST(COUNT(*) AS TEXT) FROM orders",
                vec![vec![t("2")]],
            ),
            ("SELECT -SUM(amount) FROM orders", vec![vec![I8(-30)]]),
            (
                "SELECT CASE WHEN SUM(amount) > 20 THEN 'big' ELSE 'small' END FROM orders",
                vec![vec![t("big")]],
            ),
            (
                "SELECT COALESCE(SUM(amount), 0) FROM orders HAVING SUM(amount) IS NOT NULL",
                vec![vec![I8(30)]],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "populated: {sql}");
        }

        // Grouped projection, DISTINCT inside wrapper, and HAVING filtering NULL groups.
        h.exec(&s, "CREATE TABLE grouped_orders (grp TEXT, amount INT)")
            .await;
        h.exec(
            &s,
            "INSERT INTO grouped_orders (grp, amount) VALUES ('a', 10), ('a', 10), ('a', 20), ('b', NULL)",
        )
        .await;
        for (sql, expected) in [
            (
                "SELECT grp, COALESCE(SUM(amount), 0), COALESCE(SUM(DISTINCT amount), 0), CAST(COUNT(DISTINCT amount) AS TEXT) FROM grouped_orders GROUP BY grp ORDER BY grp",
                vec![
                    vec![t("a"), I8(40), I8(30), t("2")],
                    vec![t("b"), I8(0), I8(0), t("0")],
                ],
            ),
            (
                "SELECT grp, COALESCE(SUM(amount), 0) FROM grouped_orders GROUP BY grp HAVING SUM(amount) IS NOT NULL ORDER BY grp",
                vec![vec![t("a"), I8(40)]],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "grouped: {sql}");
        }

        // Exact NUMERIC equality across SELECT DISTINCT, GROUP BY, aggregate DISTINCT, and composite keys.
        let n = |v: &str| RdbValue::Numeric(v.into());
        h.exec(&s, "CREATE TABLE num_keys (grp TEXT, raw TEXT)")
            .await;
        h.exec(&s, "INSERT INTO num_keys (grp, raw) VALUES ('a', '1.0'), ('a', '1.00'), ('a', '1.20e+3'), ('a', '1200'), ('a', '-0'), ('a', '0.00'), ('a', '9007199254740992'), ('a', '9007199254740993'), ('a', NULL), ('a', NULL), ('b', '1.00')").await;
        let grp_a: Vec<_> = [
            (n("-0"), 2),
            (n("1.0"), 2),
            (n("1.20e+3"), 2),
            (n("9007199254740992"), 1),
            (n("9007199254740993"), 1),
            (Null, 2),
        ]
        .into_iter()
        .map(|(k, c)| vec![k, I8(c)])
        .collect();
        let mut comp: Vec<_> = grp_a
            .iter()
            .map(|r| vec![t("a"), r[0].clone(), r[1].clone()])
            .collect();
        comp.push(vec![t("b"), n("1.00"), I8(1)]);
        for (sql, expected) in [
            (
                "SELECT DISTINCT CAST(raw AS NUMERIC) AS k FROM num_keys WHERE grp = 'a' ORDER BY k",
                grp_a.iter().map(|r| vec![r[0].clone()]).collect(),
            ),
            (
                "SELECT CAST(raw AS NUMERIC) AS k, COUNT(*) FROM num_keys WHERE grp = 'a' GROUP BY CAST(raw AS NUMERIC) ORDER BY k",
                grp_a,
            ),
            (
                "SELECT COUNT(DISTINCT CAST(raw AS NUMERIC)) FROM num_keys WHERE grp = 'a'",
                vec![vec![I8(5)]],
            ),
            (
                "SELECT grp, CAST(raw AS NUMERIC) AS k, COUNT(*) FROM num_keys GROUP BY grp, CAST(raw AS NUMERIC) ORDER BY grp, k",
                comp.clone(),
            ),
            (
                "SELECT DISTINCT grp, CAST(raw AS NUMERIC) AS k FROM num_keys ORDER BY grp, k",
                comp.into_iter().map(|r| r[..2].to_vec()).collect(),
            ),
            (
                "SELECT COUNT(DISTINCT CAST(raw AS NUMERIC)) FROM num_keys",
                vec![vec![I8(5)]],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "numeric: {sql}");
        }

        // Nested aggregates stay rejected with the existing UndefinedFunction diagnostic.
        let e = h.err(&s, "SELECT SUM(COUNT(*)) FROM orders").await;
        assert_eq!(e.code, RdbErrorCode::UndefinedFunction);
        assert_eq!(e.message, "function count() does not exist");
    }

    #[tokio::test]
    async fn aggregate_order_by_evaluates_while_groups_are_available() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        h.exec(
            &s,
            "CREATE TABLE orders (id INT PRIMARY KEY, grp TEXT, amount INT)",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO orders (id, grp, amount) VALUES (1, 'a', 10), (2, 'b', 30), (3, 'b', 20)",
        )
        .await;

        for (sql, expected_cols, expected_rows) in [
            (
                "SELECT grp, COUNT(*) FROM orders GROUP BY grp ORDER BY COUNT(*) DESC",
                vec!["grp", "count"],
                vec![vec![t("b"), I8(2)], vec![t("a"), I8(1)]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY SUM(amount) DESC",
                vec!["grp"],
                vec![vec![t("b")], vec![t("a")]],
            ),
            (
                "SELECT grp, COUNT(*) AS cnt FROM orders GROUP BY grp ORDER BY cnt DESC",
                vec!["grp", "cnt"],
                vec![vec![t("b"), I8(2)], vec![t("a"), I8(1)]],
            ),
            (
                "SELECT 'total' AS label FROM orders ORDER BY SUM(amount) DESC",
                vec!["label"],
                vec![vec![t("total")]],
            ),
        ] {
            h.assert_cols_rows(&s, sql, &expected_cols, expected_rows)
                .await;
        }

        // Add an all-NULL group to exercise COALESCE, ties, NULLS FIRST/LAST, HAVING, and LIMIT/OFFSET.
        h.exec(
            &s,
            "INSERT INTO orders (id, grp, amount) VALUES (4, 'c', NULL)",
        )
        .await;

        for (sql, expected_cols, expected_rows) in [
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY COALESCE(SUM(amount), 0) DESC",
                vec!["grp"],
                vec![vec![t("b")], vec![t("a")], vec![t("c")]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY COALESCE(SUM(amount), 0) ASC",
                vec!["grp"],
                vec![vec![t("c")], vec![t("a")], vec![t("b")]],
            ),
            (
                "SELECT grp, COUNT(*) FROM orders GROUP BY grp ORDER BY COUNT(*) DESC, grp ASC",
                vec!["grp", "count"],
                vec![
                    vec![t("b"), I8(2)],
                    vec![t("a"), I8(1)],
                    vec![t("c"), I8(1)],
                ],
            ),
            (
                "SELECT grp, COUNT(*) FROM orders GROUP BY grp ORDER BY COUNT(*) DESC, grp DESC",
                vec!["grp", "count"],
                vec![
                    vec![t("b"), I8(2)],
                    vec![t("c"), I8(1)],
                    vec![t("a"), I8(1)],
                ],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY SUM(amount) ASC NULLS FIRST",
                vec!["grp"],
                vec![vec![t("c")], vec![t("a")], vec![t("b")]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY SUM(amount) ASC NULLS LAST",
                vec!["grp"],
                vec![vec![t("a")], vec![t("b")], vec![t("c")]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY SUM(amount) DESC NULLS FIRST",
                vec!["grp"],
                vec![vec![t("c")], vec![t("b")], vec![t("a")]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY SUM(amount) DESC NULLS LAST",
                vec!["grp"],
                vec![vec![t("b")], vec![t("a")], vec![t("c")]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp HAVING SUM(amount) IS NOT NULL ORDER BY CASE WHEN SUM(amount) IS NULL THEN 1 / 0 ELSE SUM(amount) END DESC",
                vec!["grp"],
                vec![vec![t("b")], vec![t("a")]],
            ),
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY SUM(amount) DESC NULLS LAST LIMIT 1 OFFSET 1",
                vec!["grp"],
                vec![vec![t("a")]],
            ),
            (
                "SELECT grp, COUNT(*) FROM orders GROUP BY grp ORDER BY COUNT(*) DESC, grp ASC LIMIT 2 OFFSET 1",
                vec!["grp", "count"],
                vec![vec![t("a"), I8(1)], vec![t("c"), I8(1)]],
            ),
        ] {
            h.assert_cols_rows(&s, sql, &expected_cols, expected_rows)
                .await;
        }

        // Empty table with global aggregate only in ORDER BY still produces one aggregate row.
        h.exec(&s, "DELETE FROM orders").await;
        h.assert_cols_rows(
            &s,
            "SELECT 'empty' AS label FROM orders ORDER BY SUM(amount) DESC",
            &["label"],
            vec![vec![t("empty")]],
        )
        .await;

        // Invalid ungrouped ORDER BY references remain rejected with UndefinedColumn.
        h.exec(
            &s,
            "INSERT INTO orders (id, grp, amount) VALUES (1, 'a', 10), (2, 'b', 30)",
        )
        .await;
        for (sql, expected_msg) in [
            (
                "SELECT grp FROM orders GROUP BY grp ORDER BY amount",
                "column \"amount\" does not exist",
            ),
            (
                "SELECT grp, COUNT(*) FROM orders GROUP BY grp ORDER BY amount DESC",
                "column \"amount\" does not exist",
            ),
            (
                "SELECT COUNT(*) FROM orders ORDER BY id",
                "column \"id\" does not exist",
            ),
        ] {
            let e = h.err(&s, sql).await;
            assert_eq!(e.code, RdbErrorCode::UndefinedColumn, "code: {sql}");
            assert_eq!(e.message, expected_msg, "msg: {sql}");
        }
    }

    #[tokio::test]
    async fn global_aggregates_detected_in_between_in_and_qualified_calls() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        let b = RdbValue::Bool;

        h.exec(&s, "CREATE TABLE orders (id INT PRIMARY KEY, amount INT)")
            .await;
        h.exec(
            &s,
            "INSERT INTO orders (id, amount) VALUES (1, 10), (2, 30), (3, 20)",
        )
        .await;

        // Populated global aggregate queries: issue cases, NOT variants, bounds/list members,
        // aggregate-only ORDER BY, alias handling, and supported qualified scalar calls.
        for (sql, expected) in [
            (
                "SELECT COUNT(*) BETWEEN 1 AND 5 FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT COUNT(*) NOT BETWEEN 1 AND 5 FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT COUNT(*) NOT BETWEEN 4 AND 5 FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT SUM(amount) IN (10, 60) FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT SUM(amount) NOT IN (10, 60) FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT SUM(amount) NOT IN (10, 20) FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT 25 BETWEEN MIN(amount) AND MAX(amount) FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT 10 BETWEEN 5 AND MIN(amount) FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT 30 BETWEEN MIN(amount) AND 20 FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT 60 IN (10, SUM(amount)) FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT 60 NOT IN (10, SUM(amount)) FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT 50 IN (10, SUM(amount)) FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT 1 FROM orders ORDER BY SUM(amount) IN (10, 60)",
                vec![vec![I8(1)]],
            ),
            (
                "SELECT 1 AS flag FROM orders ORDER BY COUNT(*) BETWEEN 1 AND 5",
                vec![vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) BETWEEN 1 AND 5 AS ok FROM orders ORDER BY ok",
                vec![vec![b(true)]],
            ),
            (
                "SELECT pg_catalog.coalesce(SUM(amount), 0) FROM orders",
                vec![vec![I8(60)]],
            ),
            (
                "SELECT pg_catalog.abs(-SUM(amount)) FROM orders",
                vec![vec![I8(60)]],
            ),
            (
                "SELECT aws_commons.create_sqs_queue_arn('q-' || CAST(COUNT(*) AS TEXT)) FROM orders",
                vec![vec![t("arn:aws:sqs:us-east-1:000000000000:q-3")]],
            ),
            (
                "SELECT 1 FROM orders ORDER BY pg_catalog.coalesce(SUM(amount), 0) IN (60)",
                vec![vec![I8(1)]],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "populated: {sql}");
        }

        // Scalar controls stay on plain per-row evaluation.
        for (sql, expected) in [
            (
                "SELECT id, amount BETWEEN 15 AND 30, amount IN (10, 30) FROM orders ORDER BY id",
                vec![
                    vec![I4(1), b(false), b(true)],
                    vec![I4(2), b(true), b(true)],
                    vec![I4(3), b(true), b(false)],
                ],
            ),
            (
                "SELECT id FROM orders ORDER BY amount IN (10, 30) DESC, id ASC",
                vec![vec![I4(1)], vec![I4(2)], vec![I4(3)]],
            ),
            (
                "SELECT aws_commons.create_sqs_queue_arn('q-' || CAST(amount AS TEXT)) FROM orders ORDER BY id",
                vec![
                    vec![t("arn:aws:sqs:us-east-1:000000000000:q-10")],
                    vec![t("arn:aws:sqs:us-east-1:000000000000:q-30")],
                    vec![t("arn:aws:sqs:us-east-1:000000000000:q-20")],
                ],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "scalar: {sql}");
        }

        // Invalid qualified/nested aggregate calls and ungrouped ORDER BY remain rejected.
        for (sql, code, msg) in [
            (
                "SELECT public.count(amount) FROM orders",
                RdbErrorCode::UndefinedFunction,
                "function count() does not exist",
            ),
            (
                "SELECT public.count(*) FROM orders",
                RdbErrorCode::UndefinedFunction,
                "function count() does not exist",
            ),
            (
                "SELECT public.count(COUNT(*)) FROM orders",
                RdbErrorCode::UndefinedFunction,
                "function count() does not exist",
            ),
            (
                "SELECT public.unknown(SUM(amount)) FROM orders",
                RdbErrorCode::UndefinedFunction,
                "function unknown() does not exist",
            ),
            (
                "SELECT SUM(COUNT(*)) BETWEEN 1 AND 5 FROM orders",
                RdbErrorCode::UndefinedFunction,
                "function count() does not exist",
            ),
            (
                "SELECT COUNT(*) BETWEEN 1 AND 5 FROM orders ORDER BY id",
                RdbErrorCode::UndefinedColumn,
                "column \"id\" does not exist",
            ),
        ] {
            let e = h.err(&s, sql).await;
            assert_eq!((e.code, e.message.as_str()), (code, msg), "error: {sql}");
        }

        // Grouped query controls.
        h.exec(
            &s,
            "CREATE TABLE grouped_orders (id INT PRIMARY KEY, grp TEXT, amount INT)",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO grouped_orders (id, grp, amount) VALUES (1, 'a', 10), (2, 'b', 30), (3, 'b', 20), (4, 'c', NULL)",
        )
        .await;
        for (sql, expected) in [
            (
                "SELECT grp, COUNT(*) BETWEEN 2 AND 5, SUM(amount) IN (10, 50) FROM grouped_orders GROUP BY grp ORDER BY grp",
                vec![
                    vec![t("a"), b(false), b(true)],
                    vec![t("b"), b(true), b(true)],
                    vec![t("c"), b(false), Null],
                ],
            ),
            (
                "SELECT grp FROM grouped_orders GROUP BY grp ORDER BY SUM(amount) IN (10, 50) DESC NULLS LAST, grp ASC",
                vec![vec![t("a")], vec![t("b")], vec![t("c")]],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "grouped: {sql}");
        }

        // Three-valued BETWEEN / NOT BETWEEN with NULL bounds matches expanded comparisons.
        for (subj, lo, hi, expected) in [
            ("5", "NULL", "3", b(false)),
            ("5", "7", "NULL", b(false)),
            ("5", "NULL", "7", Null),
            ("5", "3", "NULL", Null),
            ("NULL", "3", "7", Null),
            ("5", "NULL", "NULL", Null),
            ("5", "5", "10", b(true)),
            ("10", "5", "10", b(true)),
        ] {
            let neg_expected = match &expected {
                RdbValue::Bool(v) => b(!v),
                _ => Null,
            };
            for (sql, want) in [
                (
                    format!("SELECT {subj} BETWEEN {lo} AND {hi}"),
                    expected.clone(),
                ),
                (
                    format!("SELECT ({subj} >= {lo}) AND ({subj} <= {hi})"),
                    expected,
                ),
                (
                    format!("SELECT {subj} NOT BETWEEN {lo} AND {hi}"),
                    neg_expected.clone(),
                ),
                (
                    format!("SELECT NOT (({subj} >= {lo}) AND ({subj} <= {hi}))"),
                    neg_expected,
                ),
            ] {
                assert_eq!(
                    h.rows(&s, &sql).await,
                    vec![vec![want]],
                    "between-null: {sql}"
                );
            }
        }
        for (lo, hi, retained) in [
            ("NULL", "15", vec![vec![I4(2)], vec![I4(3)]]),
            ("25", "NULL", vec![vec![I4(1)], vec![I4(3)]]),
        ] {
            for (sql, want) in [
                (
                    format!(
                        "SELECT id FROM grouped_orders WHERE amount NOT BETWEEN {lo} AND {hi} ORDER BY id"
                    ),
                    retained.clone(),
                ),
                (
                    format!(
                        "SELECT id FROM grouped_orders WHERE NOT ((amount >= {lo}) AND (amount <= {hi})) ORDER BY id"
                    ),
                    retained,
                ),
                (
                    format!(
                        "SELECT id FROM grouped_orders WHERE amount BETWEEN {lo} AND {hi} ORDER BY id"
                    ),
                    vec![],
                ),
            ] {
                assert_eq!(h.rows(&s, &sql).await, want, "between-where: {sql}");
            }
        }

        // All-NULL global input preserves SQL 3-valued BETWEEN/IN semantics.
        h.exec(&s, "DELETE FROM orders").await;
        h.exec(
            &s,
            "INSERT INTO orders (id, amount) VALUES (1, NULL), (2, NULL)",
        )
        .await;
        for (sql, expected) in [
            (
                "SELECT COUNT(*) BETWEEN 1 AND 5 FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT COUNT(amount) BETWEEN 1 AND 5 FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT SUM(amount) IN (10, 60) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT SUM(amount) NOT IN (10, 60) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT 10 BETWEEN MIN(amount) AND MAX(amount) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT 10 IN (10, SUM(amount)) FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT 20 IN (10, SUM(amount)) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT 10 NOT IN (10, SUM(amount)) FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT 20 NOT IN (10, SUM(amount)) FROM orders",
                vec![vec![Null]],
            ),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "all-null: {sql}");
        }

        // Empty global input produces one aggregate row; plain/scalar controls return zero rows.
        h.exec(&s, "DELETE FROM orders").await;
        for (sql, expected) in [
            (
                "SELECT COUNT(*) BETWEEN 1 AND 5 FROM orders",
                vec![vec![b(false)]],
            ),
            (
                "SELECT COUNT(*) NOT BETWEEN 1 AND 5 FROM orders",
                vec![vec![b(true)]],
            ),
            (
                "SELECT SUM(amount) IN (10, 60) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT SUM(amount) NOT IN (10, 60) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT 10 BETWEEN MIN(amount) AND MAX(amount) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT 10 IN (1, SUM(amount)) FROM orders",
                vec![vec![Null]],
            ),
            (
                "SELECT 1 FROM orders ORDER BY SUM(amount) IN (10, 60)",
                vec![vec![I8(1)]],
            ),
            (
                "SELECT pg_catalog.coalesce(SUM(amount), 0) FROM orders",
                vec![vec![I8(0)]],
            ),
            (
                "SELECT aws_commons.create_sqs_queue_arn('q-' || CAST(COUNT(*) AS TEXT)) FROM orders",
                vec![vec![t("arn:aws:sqs:us-east-1:000000000000:q-0")]],
            ),
            ("SELECT amount BETWEEN 1 AND 5 FROM orders", vec![]),
            ("SELECT amount IN (10, 60) FROM orders", vec![]),
            ("SELECT 1 FROM orders ORDER BY amount IN (10, 60)", vec![]),
            ("SELECT public.count(amount) FROM orders", vec![]),
        ] {
            assert_eq!(h.rows(&s, sql).await, expected, "empty: {sql}");
        }
        let e = h
            .err(&s, "SELECT public.unknown(SUM(amount)) FROM orders")
            .await;
        assert_eq!(e.code, RdbErrorCode::UndefinedFunction);
        assert_eq!(e.message, "function unknown() does not exist");
    }

    #[tokio::test]
    async fn order_by_prefers_output_alias_and_allows_unprojected_group_key() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        h.exec(&s, "CREATE TABLE t (id INT PRIMARY KEY, g INT, x INT)")
            .await;
        h.exec(
            &s,
            "INSERT INTO t VALUES (1, 1, 30), (2, 2, 10), (3, 2, 20)",
        )
        .await;

        for (sql, expected_cols, expected_rows) in [
            (
                "SELECT COUNT(*) FROM t GROUP BY g ORDER BY g DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT x AS id FROM t ORDER BY id DESC",
                vec!["id"],
                vec![vec![I4(30)], vec![I4(20)], vec![I4(10)]],
            ),
            (
                "SELECT x AS v FROM t ORDER BY v DESC",
                vec!["v"],
                vec![vec![I4(30)], vec![I4(20)], vec![I4(10)]],
            ),
            (
                "SELECT x AS id FROM t ORDER BY t.id DESC",
                vec!["id"],
                vec![vec![I4(20)], vec![I4(10)], vec![I4(30)]],
            ),
            (
                "SELECT x AS id FROM t ORDER BY id ASC LIMIT 2",
                vec!["id"],
                vec![vec![I4(10)], vec![I4(20)]],
            ),
            (
                "SELECT x AS id FROM t ORDER BY t.id ASC LIMIT 2",
                vec!["id"],
                vec![vec![I4(30)], vec![I4(10)]],
            ),
            (
                "SELECT g, COUNT(*) FROM t GROUP BY g ORDER BY g DESC",
                vec!["g", "count"],
                vec![vec![I4(2), I8(2)], vec![I4(1), I8(1)]],
            ),
            (
                "SELECT MIN(x) AS g FROM t GROUP BY g ORDER BY g DESC",
                vec!["g"],
                vec![vec![I4(30)], vec![I4(10)]],
            ),
            (
                "SELECT MIN(x) AS g FROM t GROUP BY g ORDER BY t.g DESC",
                vec!["g"],
                vec![vec![I4(10)], vec![I4(30)]],
            ),
        ] {
            h.assert_cols_rows(&s, sql, &expected_cols, expected_rows)
                .await;
        }

        for sql in [
            "SELECT COUNT(*) FROM t GROUP BY g ORDER BY x",
            "SELECT COUNT(*) FROM t GROUP BY g ORDER BY x DESC",
            "SELECT COUNT(*) FROM t ORDER BY g",
        ] {
            let e = h.err(&s, sql).await;
            assert_eq!(e.code, RdbErrorCode::UndefinedColumn, "code: {sql}");
        }

        // Computed grouping keys omitted from SELECT bind to their original group-key slots.
        let hidden = h
            .exec(
                &s,
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY g + 1 DESC",
            )
            .await;
        let alias = h
            .exec(
                &s,
                "SELECT g + 1 AS k, COUNT(*) FROM t GROUP BY g + 1 ORDER BY k DESC",
            )
            .await;
        assert_eq!(col_names(&hidden), vec!["count"]);
        assert_eq!(
            row_values(hidden.clone()),
            alias
                .rows
                .iter()
                .map(|r| vec![r.values[1].clone()])
                .collect::<Vec<_>>()
        );
        assert_eq!(row_values(hidden.clone()), vec![vec![I8(2)], vec![I8(1)]]);

        for (sql, expected_cols, expected_rows) in [
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY t.g + 1 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY t.g + 1 ORDER BY g + 1 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t a JOIN t b ON a.id = b.id GROUP BY a.g + 1 ORDER BY a.g + 1 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT g + 1 AS g, COUNT(*) FROM t GROUP BY g + 1 ORDER BY g DESC",
                vec!["g", "count"],
                vec![vec![I8(3), I8(2)], vec![I8(2), I8(1)]],
            ),
            (
                "SELECT MIN(x) AS g, COUNT(*) FROM t GROUP BY g + 1 ORDER BY g DESC",
                vec!["g", "count"],
                vec![vec![I4(30), I8(1)], vec![I4(10), I8(2)]],
            ),
            (
                "SELECT 100 AS g, COUNT(*) FROM t GROUP BY g + 1 ORDER BY g + 1 ASC",
                vec!["g", "count"],
                vec![vec![I8(100), I8(1)], vec![I8(100), I8(2)]],
            ),
            (
                "SELECT COUNT(*), g + 1 AS k FROM t GROUP BY g + 1 ORDER BY 2 ASC",
                vec!["count", "k"],
                vec![vec![I8(1), I8(2)], vec![I8(2), I8(3)]],
            ),
            (
                "SELECT g + 1 AS k, COUNT(*) FROM t GROUP BY 1 ORDER BY t.g + 1 DESC",
                vec!["k", "count"],
                vec![vec![I8(3), I8(2)], vec![I8(2), I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY SUM(x) ASC, g + 1 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (g + 1) * 2 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (t.g + 1) * 2 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY t.g + 1 ORDER BY (g + 1) * 2 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t a JOIN t b ON a.id = b.id GROUP BY a.g + 1 ORDER BY (a.g + 1) * 2 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT 100 AS g, COUNT(*) FROM t GROUP BY g + 1 ORDER BY (g + 1) * 2 ASC",
                vec!["g", "count"],
                vec![vec![I8(100), I8(1)], vec![I8(100), I8(2)]],
            ),
            (
                "SELECT MIN(x) AS g, COUNT(*) FROM t GROUP BY g + 1 ORDER BY g * 2 DESC",
                vec!["g", "count"],
                vec![vec![I4(30), I8(1)], vec![I4(10), I8(2)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY SUM(x) + (g + 1) * 2 DESC",
                vec!["count"],
                vec![vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (g + 1) * 2 DESC LIMIT 1 OFFSET 1",
                vec!["count"],
                vec![vec![I8(1)]],
            ),
        ] {
            h.assert_cols_rows(&s, sql, &expected_cols, expected_rows)
                .await;
        }

        // Mixed computed + simple keys, NULL ordering, and pagination.
        h.exec(&s, "INSERT INTO t VALUES (4, NULL, 40), (5, 2, 20)")
            .await;
        for (sql, alias_sql, expected) in [
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1, x ORDER BY g + 1 ASC NULLS LAST, x DESC",
                "SELECT g + 1 AS k, x, COUNT(*) FROM t GROUP BY g + 1, x ORDER BY k ASC NULLS LAST, x DESC",
                vec![vec![I8(1)], vec![I8(2)], vec![I8(1)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1, x ORDER BY g + 1 DESC NULLS FIRST, x ASC",
                "SELECT g + 1 AS k, x, COUNT(*) FROM t GROUP BY g + 1, x ORDER BY k DESC NULLS FIRST, x ASC",
                vec![vec![I8(1)], vec![I8(1)], vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1, x ORDER BY g + 1 ASC NULLS FIRST, x DESC LIMIT 2 OFFSET 1",
                "SELECT g + 1 AS k, x, COUNT(*) FROM t GROUP BY g + 1, x ORDER BY k ASC NULLS FIRST, x DESC LIMIT 2 OFFSET 1",
                vec![vec![I8(1)], vec![I8(2)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1, x ORDER BY (g + 1) * 2 ASC NULLS FIRST, x DESC LIMIT 2 OFFSET 1",
                "SELECT g + 1 AS k, x, COUNT(*) FROM t GROUP BY g + 1, x ORDER BY k * 2 ASC NULLS FIRST, x DESC LIMIT 2 OFFSET 1",
                vec![vec![I8(1)], vec![I8(2)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY g + 1, x ORDER BY COALESCE((g + 1) * 2, 100) DESC, x ASC LIMIT 2 OFFSET 1",
                "SELECT g + 1 AS k, x, COUNT(*) FROM t GROUP BY g + 1, x ORDER BY COALESCE(k * 2, 100) DESC, x ASC LIMIT 2 OFFSET 1",
                vec![vec![I8(1)], vec![I8(2)]],
            ),
        ] {
            let got = h.exec(&s, sql).await;
            let eq = h.exec(&s, alias_sql).await;
            assert_eq!(col_names(&got), vec!["count"], "cols: {sql}");
            assert_eq!(row_values(got.clone()), expected, "rows: {sql}");
            assert_eq!(
                row_values(got.clone()),
                eq.rows
                    .iter()
                    .map(|r| vec![r.values[2].clone()])
                    .collect::<Vec<_>>(),
                "alias equiv: {sql}"
            );
        }

        for sql in [
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY g",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY g + 2",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY x",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY u.g + 1",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY SUM(x) + g",
            "SELECT COUNT(*) FROM t a JOIN t b ON a.id = b.id GROUP BY a.g + 1 ORDER BY b.g + 1",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (g + 2) * 2",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (g + 1) + g",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (1 + g) * 2",
            "SELECT COUNT(*) FROM t GROUP BY g + 1 ORDER BY (u.g + 1) * 2",
            "SELECT COUNT(*) FROM t a JOIN t b ON a.id = b.id GROUP BY a.g + 1 ORDER BY (b.g + 1) * 2",
        ] {
            let e = h.err(&s, sql).await;
            assert_eq!(e.code, RdbErrorCode::UndefinedColumn, "code: {sql}");
        }
    }

    #[tokio::test]
    async fn aggregate_argument_counts_are_validated_before_row_evaluation() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        h.exec(
            &s,
            "CREATE TABLE t (id INT PRIMARY KEY, grp TEXT, a INT, b INT)",
        )
        .await;

        let invalid_calls = [
            // Missing arguments.
            "COUNT()",
            "SUM()",
            "AVG()",
            "MIN()",
            "MAX()",
            // Extra arguments.
            "COUNT(a, b)",
            "SUM(a, b)",
            "AVG(a, b)",
            "MIN(a, b)",
            "MAX(a, b)",
            // Invalid star forms.
            "SUM(*)",
            "AVG(*)",
            "MIN(*)",
            "MAX(*)",
            "COUNT(*, a)",
            "SUM(*, a)",
            "COUNT(a, *)",
            // Invalid DISTINCT combinations.
            "COUNT(DISTINCT *)",
            "SUM(DISTINCT *)",
            "AVG(DISTINCT *)",
            "MIN(DISTINCT *)",
            "MAX(DISTINCT *)",
            "COUNT(DISTINCT)",
            "SUM(DISTINCT)",
            "AVG(DISTINCT)",
            "MIN(DISTINCT)",
            "MAX(DISTINCT)",
            "COUNT(DISTINCT a, b)",
            "SUM(DISTINCT a, b)",
            "AVG(DISTINCT a, b)",
            "MIN(DISTINCT a, b)",
            "MAX(DISTINCT a, b)",
        ];
        let invalid_queries = [
            "SELECT grp, SUM(a, b) FROM t GROUP BY grp",
            "SELECT grp FROM t GROUP BY grp HAVING SUM(a, b) IS NOT NULL",
            "SELECT grp FROM t GROUP BY grp ORDER BY SUM(a, b)",
            "SELECT COALESCE(SUM(a, b), 0) FROM t",
            "SELECT SUM(a, b) BETWEEN 1 AND 5 FROM t",
            "SELECT SUM(COUNT(a, b)) FROM t",
            "SELECT SUM(a, b) FROM t WHERE false",
            "SELECT grp, SUM(a, b) FROM t GROUP BY grp HAVING false",
        ];

        for (label, populated) in [("empty", false), ("populated", true)] {
            if populated {
                h.exec(
                    &s,
                    "INSERT INTO t VALUES (1, 'x', 10, 100), (2, 'x', 10, 200), (3, 'x', NULL, 300), (4, 'y', 40, 400), (5, 'y', NULL, NULL)",
                )
                .await;
            }
            for call in invalid_calls {
                let sql = format!("SELECT {call} FROM t");
                let e = h.err(&s, &sql).await;
                assert_eq!(e.code, RdbErrorCode::SyntaxError, "{label}: {sql}");
            }
            for sql in invalid_queries {
                let e = h.err(&s, sql).await;
                assert_eq!(e.code, RdbErrorCode::SyntaxError, "{label}: {sql}");
            }

            // Subsequent valid statements still execute after invalid calls.
            let (expected_global, expected_grouped) = if populated {
                (
                    vec![vec![
                        I8(5),
                        I8(3),
                        I8(2),
                        I8(60),
                        I8(50),
                        RdbValue::Float8(20.0),
                        RdbValue::Float8(25.0),
                        I4(10),
                        I4(40),
                        I4(10),
                        I4(40),
                    ]],
                    vec![
                        vec![t("x"), I8(3), I8(2), I8(1), I8(20), I8(10)],
                        vec![t("y"), I8(2), I8(1), I8(1), I8(40), I8(40)],
                    ],
                )
            } else {
                (
                    vec![vec![
                        I8(0),
                        I8(0),
                        I8(0),
                        Null,
                        Null,
                        Null,
                        Null,
                        Null,
                        Null,
                        Null,
                        Null,
                    ]],
                    vec![],
                )
            };
            let rows: Vec<_> = h
                .exec(
                    &s,
                    "SELECT COUNT(*), COUNT(a), COUNT(DISTINCT a), SUM(a), SUM(DISTINCT a), AVG(a), AVG(DISTINCT a), MIN(a), MAX(a), MIN(DISTINCT a), MAX(DISTINCT a) FROM t",
                )
                .await
                .rows
                .into_iter()
                .map(|r| r.values)
                .collect();
            assert_eq!(rows, expected_global, "{label}: global controls");

            let grouped: Vec<_> = h
                .exec(
                    &s,
                    "SELECT grp, COUNT(*), COUNT(a), COUNT(DISTINCT a), SUM(a), SUM(DISTINCT a) FROM t GROUP BY grp ORDER BY grp",
                )
                .await
                .rows
                .into_iter()
                .map(|r| r.values)
                .collect();
            assert_eq!(grouped, expected_grouped, "{label}: grouped controls");
        }
    }

    #[tokio::test]
    async fn join_lookup_respects_rhs_alias_and_shadowing() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        h.exec(&s, "CREATE TABLE t (id INT PRIMARY KEY, val INT)")
            .await;
        h.exec(&s, "INSERT INTO t VALUES (1, 1), (2, 2)").await;

        let pairs = |res: contracts::rdb::RdbQueryResult| -> Vec<(i32, i32)> {
            let mut out: Vec<(i32, i32)> = res
                .rows
                .into_iter()
                .map(|r| match (r.values[0].clone(), r.values[1].clone()) {
                    (I4(l), I4(r)) => (l, r),
                    other => panic!("unexpected pair: {other:?}"),
                })
                .collect();
            out.sort_unstable();
            out
        };

        let all_four = vec![(1, 1), (1, 2), (2, 1), (2, 2)];
        let off_diag = vec![(1, 2), (2, 1)];
        let diag = vec![(1, 1), (2, 2)];
        for (label, sql, equiv_sql, expected) in [
            (
                "issue query 1 (both left)",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.val = t.id",
                Some("SELECT a.id, b.id FROM t AS a JOIN t AS b ON a.val = a.id"),
                all_four.clone(),
            ),
            (
                "issue query 2 (both left + residual)",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.val = t.id AND b.id <> t.id",
                Some("SELECT a.id, b.id FROM t AS a JOIN t AS b ON a.val = a.id AND b.id <> a.id"),
                off_diag,
            ),
            (
                "aliased rhs pk lookup",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.val = b.id",
                None,
                diag.clone(),
            ),
            (
                "aliased rhs pk lookup + residual",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.val = b.id AND b.id <> t.id",
                None,
                vec![],
            ),
            (
                "unaliased rhs pk lookup",
                "SELECT a.id, t.id FROM t AS a JOIN t ON a.val = t.id",
                None,
                diag,
            ),
            (
                "unqualified shadowed column",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.val = id",
                Some("SELECT a.id, b.id FROM t AS a JOIN t AS b ON a.val = a.id"),
                all_four,
            ),
            (
                "unaliased self-join shadowed",
                "SELECT t.id, t.id FROM t JOIN t ON t.val = t.id",
                Some("SELECT a.id, a.id FROM t AS a JOIN t AS b ON a.val = a.id"),
                vec![(1, 1), (1, 1), (2, 2), (2, 2)],
            ),
        ] {
            let got = pairs(h.exec(&s, sql).await);
            assert_eq!(got, expected, "{label}: {sql}");
            if let Some(eq_sql) = equiv_sql {
                let eq_got = pairs(h.exec(&s, eq_sql).await);
                assert_eq!(got, eq_got, "{label}: mismatch vs equivalent {eq_sql}");
            }
        }

        // Secondary index lookup and residual filtering with duplicate val.
        h.exec(&s, "CREATE INDEX idx_t_val ON t (val)").await;
        h.exec(&s, "INSERT INTO t VALUES (3, 1)").await;
        for (label, sql, equiv_sql, expected) in [
            (
                "secondary index lookup",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.id = b.val",
                None,
                vec![(1, 1), (1, 3), (2, 2)],
            ),
            (
                "secondary index lookup + residual",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.id = b.val AND b.id <> t.id",
                None,
                vec![(1, 3)],
            ),
            (
                "secondary index hidden alias",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.id = t.val",
                Some("SELECT a.id, b.id FROM t AS a JOIN t AS b ON a.id = a.val"),
                vec![(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3)],
            ),
            (
                "secondary index hidden alias + residual",
                "SELECT t.id, b.id FROM t JOIN t AS b ON t.id = t.val AND b.id <> t.id",
                Some("SELECT a.id, b.id FROM t AS a JOIN t AS b ON a.id = a.val AND b.id <> a.id"),
                vec![(1, 2), (1, 3), (2, 1), (2, 3)],
            ),
        ] {
            let got = pairs(h.exec(&s, sql).await);
            assert_eq!(got, expected, "{label}: {sql}");
            if let Some(eq_sql) = equiv_sql {
                let eq_got = pairs(h.exec(&s, eq_sql).await);
                assert_eq!(got, eq_got, "{label}: mismatch vs equivalent {eq_sql}");
            }
        }
    }

    #[tokio::test]
    async fn indexed_join_preserves_sql_equality_across_numeric_types() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // Case 1: NUMERIC '1.0' vs INT (PK and secondary index vs unindexed scan).
        h.exec(&s, "CREATE TABLE l_num (row_id INT, k NUMERIC)")
            .await;
        h.exec(
            &s,
            "INSERT INTO l_num VALUES (1, '1.0'), (2, '9.0'), (3, NULL), (4, '1.0')",
        )
        .await;
        h.exec(&s, "CREATE TABLE r_num_plain (id INT)").await;
        h.exec(&s, "CREATE TABLE r_num_pk (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "CREATE TABLE r_num_idx (id INT)").await;
        h.exec(&s, "CREATE INDEX idx_r_num_idx_id ON r_num_idx (id)")
            .await;
        for tbl in ["r_num_plain", "r_num_pk", "r_num_idx"] {
            h.exec(&s, &format!("INSERT INTO {tbl} VALUES (1), (2)"))
                .await;
        }

        // Case 2: FLOAT8 9007199254740992 vs BIGINT keys 9007199254740992 and 9007199254740993.
        h.exec(&s, "CREATE TABLE l_flt (row_id INT, k FLOAT8)")
            .await;
        h.exec(
            &s,
            "INSERT INTO l_flt VALUES (1, 9007199254740992.0), (2, 9007199254740996.0), (3, NULL)",
        )
        .await;
        h.exec(&s, "CREATE TABLE r_big_plain (id BIGINT)").await;
        h.exec(&s, "CREATE TABLE r_big_pk (id BIGINT PRIMARY KEY)")
            .await;
        h.exec(&s, "CREATE TABLE r_big_idx (id BIGINT)").await;
        h.exec(&s, "CREATE INDEX idx_r_big_idx_id ON r_big_idx (id)")
            .await;
        for tbl in ["r_big_plain", "r_big_pk", "r_big_idx"] {
            h.exec(
                &s,
                &format!("INSERT INTO {tbl} VALUES (9007199254740992), (9007199254740993)"),
            )
            .await;
        }

        // Case 3: Mixed composite predicate (unsafe NUMERIC=INT + safe INT=INT on secondary index).
        h.exec(&s, "CREATE TABLE l_mix (row_id INT, k NUMERIC, tag INT)")
            .await;
        h.exec(
            &s,
            "INSERT INTO l_mix VALUES (1, '1.0', 10), (2, '2.0', 10), (3, '1.0', 20)",
        )
        .await;
        h.exec(&s, "CREATE TABLE r_mix_plain (id INT, tag INT, val INT)")
            .await;
        h.exec(
            &s,
            "CREATE TABLE r_mix_pk (id INT PRIMARY KEY, tag INT, val INT)",
        )
        .await;
        h.exec(&s, "CREATE INDEX idx_r_mix_pk_tag ON r_mix_pk (tag)")
            .await;
        for tbl in ["r_mix_plain", "r_mix_pk"] {
            h.exec(
                &s,
                &format!("INSERT INTO {tbl} VALUES (1, 10, 100), (2, 10, 200)"),
            )
            .await;
        }

        let sorted_rows = |res: contracts::rdb::RdbQueryResult| -> Vec<Vec<RdbValue>> {
            let mut rows = row_values(res);
            rows.sort_by_key(|row| format!("{row:?}"));
            rows
        };

        let num_inner = vec![
            vec![I4(1), RdbValue::Numeric("1.0".into()), I4(1)],
            vec![I4(4), RdbValue::Numeric("1.0".into()), I4(1)],
        ];
        let num_left = vec![
            vec![I4(1), RdbValue::Numeric("1.0".into()), I4(1)],
            vec![I4(2), RdbValue::Numeric("9.0".into()), Null],
            vec![I4(3), Null, Null],
            vec![I4(4), RdbValue::Numeric("1.0".into()), I4(1)],
        ];
        let flt_val = RdbValue::Float8(9_007_199_254_740_992.0);
        let flt_inner = vec![
            vec![I4(1), flt_val.clone(), I8(9_007_199_254_740_992)],
            vec![I4(1), flt_val.clone(), I8(9_007_199_254_740_993)],
        ];
        let flt_left = vec![
            vec![I4(1), flt_val.clone(), I8(9_007_199_254_740_992)],
            vec![I4(1), flt_val, I8(9_007_199_254_740_993)],
            vec![I4(2), RdbValue::Float8(9_007_199_254_740_996.0), Null],
            vec![I4(3), Null, Null],
        ];
        let mix_inner = vec![vec![I4(1), I4(1), I4(100)], vec![I4(2), I4(2), I4(200)]];
        let mix_left = vec![
            vec![I4(1), I4(1), I4(100)],
            vec![I4(2), I4(2), I4(200)],
            vec![I4(3), Null, Null],
        ];

        for (label, lhs, plain_rhs, indexed_tables, on_clauses, cols, inner_exp, left_exp) in [
            (
                "numeric_vs_int",
                "l_num",
                "r_num_plain",
                &["r_num_pk", "r_num_idx"][..],
                &["l.k = r.id", "r.id = l.k"][..],
                "l.row_id, l.k, r.id",
                &num_inner,
                &num_left,
            ),
            (
                "float8_vs_bigint",
                "l_flt",
                "r_big_plain",
                &["r_big_pk", "r_big_idx"][..],
                &["l.k = r.id", "r.id = l.k"][..],
                "l.row_id, l.k, r.id",
                &flt_inner,
                &flt_left,
            ),
            (
                "mixed_composite_residual",
                "l_mix",
                "r_mix_plain",
                &["r_mix_pk"][..],
                &["l.k = r.id AND l.tag = r.tag"][..],
                "l.row_id, r.id, r.val",
                &mix_inner,
                &mix_left,
            ),
        ] {
            for (join_kind, expected) in [("INNER", inner_exp), ("LEFT", left_exp)] {
                for on_clause in on_clauses {
                    let plain_sql = format!(
                        "SELECT {cols} FROM {lhs} AS l {join_kind} JOIN {plain_rhs} AS r ON {on_clause}"
                    );
                    let plain_got = sorted_rows(h.exec(&s, &plain_sql).await);
                    assert_eq!(
                        plain_got, *expected,
                        "{label} {join_kind} {on_clause} (plain)"
                    );
                    for idx_rhs in indexed_tables {
                        let idx_sql = format!(
                            "SELECT {cols} FROM {lhs} AS l {join_kind} JOIN {idx_rhs} AS r ON {on_clause}"
                        );
                        let idx_got = sorted_rows(h.exec(&s, &idx_sql).await);
                        assert_eq!(
                            idx_got, plain_got,
                            "{label} {join_kind} {on_clause} ({idx_rhs} vs {plain_rhs})"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn ordinal_order_by_and_group_by_bind_expanded_projection() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        h.exec(
            &s,
            "CREATE TABLE t (id INT PRIMARY KEY, grp TEXT, score INT)",
        )
        .await;

        // 1. Invalid references fail even on empty input.
        for (sql, expected_msg) in [
            (
                "SELECT grp, score FROM t ORDER BY 0",
                "ORDER BY position 0 is not in select list",
            ),
            (
                "SELECT grp, score FROM t ORDER BY 3",
                "ORDER BY position 3 is not in select list",
            ),
            (
                "SELECT * FROM t ORDER BY 4",
                "ORDER BY position 4 is not in select list",
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 0",
                "GROUP BY position 0 is not in select list",
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 3",
                "GROUP BY position 3 is not in select list",
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 2",
                "aggregate functions are not allowed in GROUP BY",
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY 1",
                "aggregate functions are not allowed in GROUP BY",
            ),
            (
                "SELECT grp, COALESCE(SUM(score), 0) FROM t GROUP BY 2",
                "aggregate functions are not allowed in GROUP BY",
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 1 ORDER BY 0",
                "ORDER BY position 0 is not in select list",
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 1 ORDER BY 3",
                "ORDER BY position 3 is not in select list",
            ),
            (
                "SELECT *, COUNT(*) FROM t GROUP BY 5",
                "GROUP BY position 5 is not in select list",
            ),
        ] {
            let e = h.err(&s, sql).await;
            assert_eq!(e.code, RdbErrorCode::SyntaxError, "code: {sql}");
            assert_eq!(e.message, expected_msg, "msg: {sql}");
        }

        // Valid ordinal queries return empty rows and preserve column names on empty input.
        for (sql, equiv_sql, expected_cols) in [
            (
                "SELECT grp, score FROM t ORDER BY 2 DESC, 1 ASC",
                "SELECT grp, score FROM t ORDER BY score DESC, grp ASC",
                vec!["grp", "score"],
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 1 ORDER BY 2 DESC, 1 ASC",
                "SELECT grp, COUNT(*) FROM t GROUP BY grp ORDER BY COUNT(*) DESC, grp ASC",
                vec!["grp", "count"],
            ),
        ] {
            let got = h.exec(&s, sql).await;
            let eq = h.exec(&s, equiv_sql).await;
            let cols = col_names(&got);
            assert_eq!(cols, expected_cols, "cols: {sql}");
            assert!(got.rows.is_empty(), "empty rows: {sql}");
            assert_eq!(
                got.columns
                    .iter()
                    .map(|c| c.col_type.clone())
                    .collect::<Vec<_>>(),
                eq.columns
                    .iter()
                    .map(|c| c.col_type.clone())
                    .collect::<Vec<_>>(),
                "meta: {sql}"
            );
        }

        // 2. Populated table matching issue #3032 evidence plus NULL ordering cases.
        h.exec(
            &s,
            "INSERT INTO t (id, grp, score) VALUES (1, 'a', 30), (2, 'b', 10), (3, 'b', 20)",
        )
        .await;

        for (sql, equiv_sql, expected) in [
            (
                "SELECT grp, score FROM t ORDER BY 2 DESC, 1 ASC LIMIT 2 OFFSET 1",
                "SELECT grp, score FROM t ORDER BY score DESC, grp ASC LIMIT 2 OFFSET 1",
                vec![vec![t("b"), I4(20)], vec![t("b"), I4(10)]],
            ),
            (
                "SELECT grp, COUNT(*) FROM t GROUP BY 1 ORDER BY 2 DESC, 1 ASC",
                "SELECT grp, COUNT(*) FROM t GROUP BY grp ORDER BY COUNT(*) DESC, grp ASC",
                vec![vec![t("b"), I8(2)], vec![t("a"), I8(1)]],
            ),
            (
                "SELECT * FROM t ORDER BY 3 DESC, 2 ASC, 1 ASC",
                "SELECT * FROM t ORDER BY score DESC, grp ASC, id ASC",
                vec![
                    vec![I4(1), t("a"), I4(30)],
                    vec![I4(3), t("b"), I4(20)],
                    vec![I4(2), t("b"), I4(10)],
                ],
            ),
            (
                "SELECT t.*, score + 1 AS next_score FROM t ORDER BY 4 DESC, 1 ASC",
                "SELECT t.*, score + 1 AS next_score FROM t ORDER BY score + 1 DESC, id ASC",
                vec![
                    vec![I4(1), t("a"), I4(30), I8(31)],
                    vec![I4(3), t("b"), I4(20), I8(21)],
                    vec![I4(2), t("b"), I4(10), I8(11)],
                ],
            ),
            (
                "SELECT *, COUNT(*) FROM t GROUP BY 1, 2, 3 ORDER BY 4 DESC, 1 ASC",
                "SELECT id, grp, score, COUNT(*) FROM t GROUP BY id, grp, score ORDER BY COUNT(*) DESC, id ASC",
                vec![
                    vec![I4(1), t("a"), I4(30), I8(1)],
                    vec![I4(2), t("b"), I4(10), I8(1)],
                    vec![I4(3), t("b"), I4(20), I8(1)],
                ],
            ),
            (
                "SELECT score AS grp, grp AS score FROM t ORDER BY 1 DESC, 2 ASC",
                "SELECT score AS grp, grp AS score FROM t ORDER BY t.score DESC, t.grp ASC",
                vec![
                    vec![I4(30), t("a")],
                    vec![I4(20), t("b")],
                    vec![I4(10), t("b")],
                ],
            ),
            (
                "SELECT grp, score FROM t ORDER BY 2 DESC, id ASC",
                "SELECT grp, score FROM t ORDER BY score DESC, id ASC",
                vec![
                    vec![t("a"), I4(30)],
                    vec![t("b"), I4(20)],
                    vec![t("b"), I4(10)],
                ],
            ),
            (
                "SELECT grp AS g, COUNT(*) FROM t GROUP BY 1 ORDER BY t.grp DESC",
                "SELECT grp AS g, COUNT(*) FROM t GROUP BY grp ORDER BY t.grp DESC",
                vec![vec![t("b"), I8(2)], vec![t("a"), I8(1)]],
            ),
            (
                "SELECT score AS grp, COUNT(*) FROM t GROUP BY 1 ORDER BY 1 ASC",
                "SELECT score AS grp, COUNT(*) FROM t GROUP BY score ORDER BY score ASC",
                vec![
                    vec![I4(10), I8(1)],
                    vec![I4(20), I8(1)],
                    vec![I4(30), I8(1)],
                ],
            ),
            (
                "SELECT a.id, b.id FROM t a JOIN t b ON a.id = b.id ORDER BY 2 DESC",
                "SELECT a.id, b.id FROM t a JOIN t b ON a.id = b.id ORDER BY b.id DESC",
                vec![vec![I4(3), I4(3)], vec![I4(2), I4(2)], vec![I4(1), I4(1)]],
            ),
            // Non-bare constants stay scalar expressions, not positional ordinals.
            (
                "SELECT grp, score FROM t ORDER BY 1 + 0",
                "SELECT grp, score FROM t ORDER BY 99 + 0",
                vec![
                    vec![t("a"), I4(30)],
                    vec![t("b"), I4(10)],
                    vec![t("b"), I4(20)],
                ],
            ),
            (
                "SELECT grp, score FROM t ORDER BY -1",
                "SELECT grp, score FROM t ORDER BY -99",
                vec![
                    vec![t("a"), I4(30)],
                    vec![t("b"), I4(10)],
                    vec![t("b"), I4(20)],
                ],
            ),
            (
                "SELECT grp, score FROM t ORDER BY 1::int",
                "SELECT grp, score FROM t ORDER BY 99::int",
                vec![
                    vec![t("a"), I4(30)],
                    vec![t("b"), I4(10)],
                    vec![t("b"), I4(20)],
                ],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY 1 + 0",
                "SELECT COUNT(*) FROM t GROUP BY 99 + 0",
                vec![vec![I8(3)]],
            ),
            (
                "SELECT 2, COUNT(*) FROM t GROUP BY 1 ORDER BY 1",
                "SELECT 2, COUNT(*) FROM t GROUP BY 2 + 0 ORDER BY 2 + 0",
                vec![vec![I8(2), I8(3)]],
            ),
            (
                "SELECT grp, score FROM t ORDER BY 2 DESC LIMIT 1",
                "SELECT grp, score FROM t ORDER BY score DESC LIMIT 1",
                vec![vec![t("a"), I4(30)]],
            ),
        ] {
            let got = h.exec(&s, sql).await;
            let eq = h.exec(&s, equiv_sql).await;
            let got_rows = row_values(got.clone());
            let eq_rows = row_values(eq.clone());
            assert_eq!(got_rows, expected, "rows: {sql}");
            assert_eq!(got_rows, eq_rows, "equiv mismatch: {sql} vs {equiv_sql}");
            assert_eq!(
                col_names(&got),
                col_names(&eq),
                "cols mismatch: {sql} vs {equiv_sql}"
            );
        }

        // 3. NULL ordering and paging with ordinals.
        h.exec(&s, "INSERT INTO t (id, grp, score) VALUES (4, 'c', NULL)")
            .await;
        for (sql, equiv_sql, expected) in [
            (
                "SELECT grp, score FROM t ORDER BY 2 DESC NULLS FIRST",
                "SELECT grp, score FROM t ORDER BY score DESC NULLS FIRST",
                vec![
                    vec![t("c"), Null],
                    vec![t("a"), I4(30)],
                    vec![t("b"), I4(20)],
                    vec![t("b"), I4(10)],
                ],
            ),
            (
                "SELECT grp, score FROM t ORDER BY 2 DESC NULLS LAST LIMIT 2 OFFSET 1",
                "SELECT grp, score FROM t ORDER BY score DESC NULLS LAST LIMIT 2 OFFSET 1",
                vec![vec![t("b"), I4(20)], vec![t("b"), I4(10)]],
            ),
            (
                "SELECT grp, score FROM t ORDER BY 2 ASC NULLS FIRST",
                "SELECT grp, score FROM t ORDER BY score ASC NULLS FIRST",
                vec![
                    vec![t("c"), Null],
                    vec![t("b"), I4(10)],
                    vec![t("b"), I4(20)],
                    vec![t("a"), I4(30)],
                ],
            ),
            (
                "SELECT grp, score FROM t ORDER BY 2 ASC NULLS LAST",
                "SELECT grp, score FROM t ORDER BY score ASC NULLS LAST",
                vec![
                    vec![t("b"), I4(10)],
                    vec![t("b"), I4(20)],
                    vec![t("a"), I4(30)],
                    vec![t("c"), Null],
                ],
            ),
        ] {
            let got = h.rows(&s, sql).await;
            let eq = h.rows(&s, equiv_sql).await;
            assert_eq!(got, expected, "nulls: {sql}");
            assert_eq!(got, eq, "nulls equiv: {sql} vs {equiv_sql}");
        }

        // 4. Direct slot binding for aliases, duplicate output names, unprojected group keys, and lazy fallback.
        for (sql, equiv_sql, expected) in [
            (
                "SELECT score AS grp, grp AS score FROM t ORDER BY grp DESC NULLS LAST, t.grp ASC",
                "SELECT score AS grp, grp AS score FROM t ORDER BY t.score DESC NULLS LAST, t.grp ASC",
                vec![
                    vec![I4(30), t("a")],
                    vec![I4(20), t("b")],
                    vec![I4(10), t("b")],
                    vec![Null, t("c")],
                ],
            ),
            (
                "SELECT score AS x, id AS x FROM t ORDER BY x DESC NULLS LAST, id ASC",
                "SELECT score AS x, id AS x FROM t ORDER BY 1 DESC NULLS LAST, 2 ASC",
                vec![
                    vec![I4(30), I4(1)],
                    vec![I4(20), I4(3)],
                    vec![I4(10), I4(2)],
                    vec![Null, I4(4)],
                ],
            ),
            (
                "SELECT id FROM t GROUP BY id, score + 0, grp ORDER BY t.grp DESC, t.id ASC",
                "SELECT id FROM t GROUP BY id, score + 0, grp ORDER BY grp DESC, id ASC",
                vec![vec![I4(4)], vec![I4(2)], vec![I4(3)], vec![I4(1)]],
            ),
            (
                "SELECT COUNT(*) FROM t GROUP BY grp ORDER BY grp ASC",
                "SELECT COUNT(*) FROM t GROUP BY grp ORDER BY t.grp ASC",
                vec![vec![I8(1)], vec![I8(2)], vec![I8(1)]],
            ),
            (
                "SELECT id, grp, score FROM t ORDER BY grp ASC, score + 0 DESC NULLS LAST, id ASC",
                "SELECT id, grp, score FROM t ORDER BY 2 ASC, 3 DESC NULLS LAST, 1 ASC",
                vec![
                    vec![I4(1), t("a"), I4(30)],
                    vec![I4(3), t("b"), I4(20)],
                    vec![I4(2), t("b"), I4(10)],
                    vec![I4(4), t("c"), Null],
                ],
            ),
        ] {
            let got = h.rows(&s, sql).await;
            let eq = h.rows(&s, equiv_sql).await;
            assert_eq!(got, expected, "bound: {sql}");
            assert_eq!(got, eq, "bound equiv: {sql} vs {equiv_sql}");
        }
        for sql in [
            "SELECT grp FROM t WHERE 1 = 0 ORDER BY missing_col",
            "SELECT grp FROM t GROUP BY grp HAVING 1 = 0 ORDER BY missing_col",
        ] {
            assert!(h.exec(&s, sql).await.rows.is_empty(), "empty: {sql}");
        }
        assert_eq!(
            h.err(
                &s,
                "SELECT grp FROM t GROUP BY grp ORDER BY 1/0, missing_col"
            )
            .await
            .code,
            RdbErrorCode::DivisionByZero
        );
    }

    #[tokio::test]
    async fn like_and_ilike_treat_pattern_percent_as_wildcard_with_literal_percent_input() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        let mut failures = Vec::new();
        for (sql, expected) in [
            // Core bug: leading literal '%' in input with wildcard '%' in pattern.
            ("SELECT '%abc' LIKE '%'", RdbValue::Bool(true)),
            ("SELECT 'abc' LIKE '%'", RdbValue::Bool(true)),
            ("SELECT '%' LIKE '%'", RdbValue::Bool(true)),
            ("SELECT '%abc' LIKE '%abc'", RdbValue::Bool(true)),
            // Case-insensitive suffix requiring backtracking past literal '%' and partial matches.
            ("SELECT '%xAbC' ILIKE '%abc'", RdbValue::Bool(true)),
            ("SELECT '%a%xy%XyZ' ILIKE '%XYZ'", RdbValue::Bool(true)),
            // Repeated '%'.
            ("SELECT '%%%' LIKE '%'", RdbValue::Bool(true)),
            ("SELECT 'a%b' LIKE 'a%%b'", RdbValue::Bool(true)),
            ("SELECT '%%xabc' LIKE '%%abc'", RdbValue::Bool(true)),
            ("SELECT '%a%' LIKE '%%%a%'", RdbValue::Bool(true)),
            ("SELECT 'a' LIKE 'a%%'", RdbValue::Bool(true)),
            // Empty text.
            ("SELECT '' LIKE ''", RdbValue::Bool(true)),
            ("SELECT '' LIKE '%'", RdbValue::Bool(true)),
            ("SELECT '' ILIKE '%%%'", RdbValue::Bool(true)),
            ("SELECT '' LIKE '_'", RdbValue::Bool(false)),
            ("SELECT '' LIKE '%%%_%'", RdbValue::Bool(false)),
            // '_' single-character wildcard.
            ("SELECT '%' LIKE '_'", RdbValue::Bool(true)),
            ("SELECT '%a' LIKE '_a'", RdbValue::Bool(true)),
            ("SELECT '%a' LIKE '_'", RdbValue::Bool(false)),
            ("SELECT '%' LIKE '__'", RdbValue::Bool(false)),
            ("SELECT '%%' LIKE '%_%'", RdbValue::Bool(true)),
            ("SELECT '%%xy' LIKE '%_y'", RdbValue::Bool(true)),
            // Unicode matching and case folding.
            ("SELECT '%한글%αβ' LIKE '%글%α%'", RdbValue::Bool(true)),
            ("SELECT '%cafÉ%' ILIKE '%é%'", RdbValue::Bool(true)),
            ("SELECT '%😀%' LIKE '%😀_'", RdbValue::Bool(true)),
            ("SELECT '%한글' LIKE '%%글'", RdbValue::Bool(true)),
            ("SELECT '%한글' LIKE '_글'", RdbValue::Bool(false)),
            // Negative matches.
            ("SELECT '%abc' LIKE '%abd'", RdbValue::Bool(false)),
            ("SELECT '%abc' LIKE 'a%'", RdbValue::Bool(false)),
            ("SELECT '%abc' LIKE 'abc'", RdbValue::Bool(false)),
            ("SELECT '%abc' ILIKE '%XYZ'", RdbValue::Bool(false)),
            // NULL propagation.
            ("SELECT NULL LIKE '%'", Null),
            ("SELECT '%abc' LIKE NULL", Null),
            ("SELECT NULL ILIKE '%'", Null),
            ("SELECT '%abc' ILIKE NULL", Null),
        ] {
            let got = h.exec(&s, sql).await.rows[0].values[0].clone();
            if got != expected {
                failures.push(format!("{sql}: got {got:?}, expected {expected:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "LIKE/ILIKE mismatches:\n{}",
            failures.join("\n")
        );
    }
}

mod vector_plans {
    use crate::support::{RdbHarness, t};
    use RdbValue::{Int4 as I4, Int8 as I8};
    use contracts::rdb::{
        RdbErrorCode, RdbIsolationLevel, RdbPort, RdbResultCap, RdbSessionContext, RdbValue,
    };

    #[tokio::test]
    async fn vector_topk_preserves_sql_window_distinct_and_grouped_results() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // Small indexed fixture with distinct distances and duplicate group/projected values.
        h.exec(
            &s,
            "CREATE TABLE docs (id INT PRIMARY KEY, grp TEXT, emb VECTOR(2))",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO docs VALUES \
             (1, 'a', '[1.0, 0.0]'), \
             (2, 'a', '[0.9, 0.0]'), \
             (3, 'b', '[0.8, 0.0]'), \
             (4, 'b', '[0.7, 0.0]'), \
             (5, 'c', '[0.6, 0.0]')",
        )
        .await;
        h.exec(
            &s,
            "CREATE INDEX docs_emb_idx ON docs USING hnsw (emb vector_l2_ops)",
        )
        .await;

        // Confirm the WHERE true baseline forces the ordinary scan.
        let baseline_plan = h
            .explain(
                &s,
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
            )
            .await;
        assert!(
            baseline_plan.contains("StreamingSeqScan"),
            "expected ordinary baseline plan, got: {baseline_plan}"
        );

        // Table-driven pagination, DISTINCT, and grouped comparisons against the ordinary scan.
        let cases = [
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
                vec![vec![I4(3)], vec![I4(4)]],
                "VectorTopK",
                Some("top_k=4"),
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 0",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 0",
                vec![vec![I4(1)], vec![I4(2)]],
                "VectorTopK",
                Some("top_k=2"),
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 4",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 4",
                vec![vec![I4(5)]],
                "VectorTopK",
                Some("top_k=6"),
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 0",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 0",
                vec![],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 0 OFFSET 2",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 0 OFFSET 2",
                vec![],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 10",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 10",
                vec![],
                "VectorTopK",
                Some("top_k=12"),
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 9223372036854775807 OFFSET 9223372036854775807",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 9223372036854775807 OFFSET 9223372036854775807",
                vec![],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' OFFSET 2",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' OFFSET 2",
                vec![vec![I4(3)], vec![I4(4)], vec![I4(5)]],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]'",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]'",
                vec![
                    vec![I4(1)],
                    vec![I4(2)],
                    vec![I4(3)],
                    vec![I4(4)],
                    vec![I4(5)],
                ],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT DISTINCT grp FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2",
                "SELECT DISTINCT grp FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2",
                vec![vec![t("a")], vec![t("b")]],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT DISTINCT grp FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 1",
                "SELECT DISTINCT grp FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 1",
                vec![vec![t("b")], vec![t("c")]],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT grp, COUNT(*) FROM docs GROUP BY grp ORDER BY MIN(id) LIMIT 2",
                "SELECT grp, COUNT(*) FROM docs WHERE true GROUP BY grp ORDER BY MIN(id) LIMIT 2",
                vec![vec![t("a"), I8(2)], vec![t("b"), I8(2)]],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT grp, COUNT(*) FROM docs GROUP BY grp ORDER BY grp LIMIT 2 OFFSET 1",
                "SELECT grp, COUNT(*) FROM docs WHERE true GROUP BY grp ORDER BY grp LIMIT 2 OFFSET 1",
                vec![vec![t("b"), I8(2)], vec![t("c"), I8(1)]],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT grp, MIN(emb <-> '[1,0]') FROM docs GROUP BY grp ORDER BY MIN(emb <-> '[1,0]') LIMIT 2",
                "SELECT grp, MIN(emb <-> '[1,0]') FROM docs WHERE true GROUP BY grp ORDER BY MIN(emb <-> '[1,0]') LIMIT 2",
                vec![
                    vec![t("a"), RdbValue::Float8(0.0)],
                    vec![t("b"), RdbValue::Float8(0.19999998807907104)],
                ],
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT COUNT(*) FROM docs ORDER BY MIN(emb <-> '[1,0]') LIMIT 1",
                "SELECT COUNT(*) FROM docs WHERE true ORDER BY MIN(emb <-> '[1,0]') LIMIT 1",
                vec![vec![I8(5)]],
                "StreamingSeqScan",
                None,
            ),
        ];

        for (sql, baseline_sql, expected, want_plan, want_detail) in cases {
            let got = h.rows(&s, sql).await;
            let baseline = h.rows(&s, baseline_sql).await;
            assert_eq!(got, baseline, "vs baseline: {sql}");
            assert_eq!(got, expected, "expected rows: {sql}");
            let plan = h.explain(&s, sql).await;
            assert!(
                plan.contains(want_plan),
                "plan mismatch for {sql}: expected {want_plan}, got {plan}"
            );
            if let Some(detail) = want_detail {
                assert!(
                    plan.contains(detail),
                    "plan detail mismatch for {sql}: expected {detail}, got {plan}"
                );
            }
        }

        for (sql, baseline_sql, code, state) in [
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET -5",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET -5",
                RdbErrorCode::InvalidRowCountInResultOffsetClause,
                "2201X",
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT -1",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT -1",
                RdbErrorCode::InvalidRowCountInLimitClause,
                "2201W",
            ),
        ] {
            h.assert_err_state(&s, sql, code, state).await;
            h.assert_err_state(&s, baseline_sql, code, state).await;
            h.assert_err_state(&s, &format!("EXPLAIN {sql}"), code, state)
                .await;
        }

        // Checked float -> bigint parity for LIMIT and OFFSET (VectorTopK, normal SELECT, EXPLAIN).
        for (sql, want) in [
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT (1.75::float8)",
                Ok(vec![vec![I4(1)], vec![I4(2)]]),
            ),
            (
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET ((-0.75)::float4)",
                Err("2201X"),
            ),
        ] {
            let got = h
                .engine
                .execute_statement(&s, sql, &[])
                .await
                .map(crate::support::row_values)
                .map_err(|e| e.sqlstate());
            assert_eq!(got, want, "{sql}");
        }
        let (p63, f4, f8) = (2.0f64.powi(63), RdbValue::Float4, RdbValue::Float8);
        for (v, want) in [
            (f8(1.75), Ok(2i64)),
            (f4(-0.75), Err("neg")),
            (f8(0.5), Ok(0)),
            (f8(-0.5), Ok(0)),
            (f4(1.5), Ok(2)),
            (f8(2.5), Ok(2)),
            (f8(3.5), Ok(4)),
            (f4(f32::NAN), Err("22003")),
            (f8(f64::INFINITY), Err("22003")),
            (f8(f64::NEG_INFINITY), Err("22003")),
            (f8(p63), Err("22003")),
            (f8(p63 - 1024.0), Ok(i64::MAX - 1023)),
            (f4(2.0f32.powi(63)), Err("22003")),
            (f8(-p63), Err("neg")),
            (RdbValue::Null, Ok(-1)),
            (I4(-1), Err("neg")),
        ] {
            for (q, c, neg, lim) in [
                ("LIMIT $1", "LIMIT ($1)::bigint", "2201W", true),
                (
                    "LIMIT 2 OFFSET $1",
                    "LIMIT 2 OFFSET ($1)::bigint",
                    "2201X",
                    false,
                ),
            ] {
                let exp_err = want.err().map(|e| if e == "neg" { neg } else { e });
                for pfx in [
                    "SELECT id FROM docs ORDER BY emb <-> '[1,0]'",
                    "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]'",
                    "EXPLAIN SELECT id FROM docs ORDER BY emb <-> '[1,0]'",
                ] {
                    let (mut res, ps) = (Vec::with_capacity(2), [v.clone()]);
                    for tail in [q, c] {
                        let sql = format!("{pfx} {tail}");
                        res.push(
                            h.engine
                                .execute_statement(&s, &sql, &ps)
                                .await
                                .map(crate::support::row_values)
                                .map_err(|e| e.sqlstate()),
                        );
                    }
                    assert_eq!(
                        (res[0].as_ref().err().copied(), &res[0]),
                        (exp_err, &res[1]),
                        "{pfx} {q} {v:?}"
                    );
                    if pfx.starts_with("EXPLAIN")
                        && let (Ok(n), Ok(rows)) = (want, &res[0])
                        && let RdbValue::Text(plan) = &rows[0][0]
                    {
                        let (tk, ok) = if lim {
                            (n, (1..=1024).contains(&n))
                        } else {
                            (n.max(0).saturating_add(2), n <= 1022)
                        };
                        let want_p = if ok {
                            format!("top_k={tk}")
                        } else {
                            "StreamingSeqScan".into()
                        };
                        assert!(
                            plan.contains(&want_p),
                            "{pfx} {q} {v:?}: {want_p} not in {plan}"
                        );
                    }
                }
            }
        }

        // Transactions must still bypass VectorTopK.
        let (tx_s, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let tx_plan = h
            .explain(
                &tx_s,
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
            )
            .await;
        assert!(
            tx_plan.contains("StreamingSeqScan"),
            "expected StreamingSeqScan inside tx, got: {tx_plan}"
        );
        h.engine.rollback_tx(&tx_s, tx_id).await.unwrap();

        // Large fixture (> 1024 rows) exercising omitted LIMIT (> 64), exact 1024 bound,
        // > 1024 fallback, and explicit RdbResultCap preservation.
        const TOTAL_ROWS: i32 = 1030;
        h.exec(
            &s,
            "CREATE TABLE big_docs (id INT PRIMARY KEY, emb VECTOR(2))",
        )
        .await;
        h.exec(
            &s,
            "CREATE INDEX big_docs_emb_idx ON big_docs USING hnsw (emb vector_l2_ops)",
        )
        .await;
        let mut start = 1;
        while start <= TOTAL_ROWS {
            let end = (start + 99).min(TOTAL_ROWS);
            let values = (start..=end)
                .map(|i| format!("({i}, '[{i}.0, 0.0]')"))
                .collect::<Vec<_>>()
                .join(", ");
            h.exec(&s, &format!("INSERT INTO big_docs VALUES {values}"))
                .await;
            start = end + 1;
        }

        let generous_cap = Some(RdbResultCap {
            max_rows: Some(2000),
            max_bytes: Some(4 * 1024 * 1024),
        });
        let ids = |rows: &[contracts::rdb::RdbRow]| -> Vec<i32> {
            rows.iter()
                .map(|r| match r.values[0] {
                    I4(v) => v,
                    ref other => panic!("expected int4 id, got {other:?}"),
                })
                .collect()
        };

        for (sql, want_ids, want_plan, want_detail) in [
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]'",
                (1..=TOTAL_ROWS).collect::<Vec<_>>(),
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1024",
                (1..=1024).collect::<Vec<_>>(),
                "VectorTopK",
                Some("top_k=1024"),
            ),
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1023 OFFSET 1",
                (2..=1024).collect::<Vec<_>>(),
                "VectorTopK",
                Some("top_k=1024"),
            ),
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1025",
                (1..=1025).collect::<Vec<_>>(),
                "StreamingSeqScan",
                None,
            ),
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1024 OFFSET 1",
                (2..=1025).collect::<Vec<_>>(),
                "StreamingSeqScan",
                None,
            ),
        ] {
            let plan = h.explain(&s, sql).await;
            assert!(
                plan.contains(want_plan),
                "big plan mismatch for {sql}: expected {want_plan}, got {plan}"
            );
            if let Some(detail) = want_detail {
                assert!(
                    plan.contains(detail),
                    "big plan detail mismatch for {sql}: expected {detail}, got {plan}"
                );
            }
            let res = h
                .engine
                .execute_statement_capped(&s, sql, &[], generous_cap)
                .await
                .expect(sql);
            assert!(!res.truncated, "unexpected truncation for {sql}");
            assert_eq!(ids(&res.rows), want_ids, "big rows mismatch for {sql}");
        }

        // Explicit result caps still truncate both VectorTopK and fallback plans.
        for (sql, max_rows, want_ids) in [
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1024",
                100,
                (1..=100).collect::<Vec<_>>(),
            ),
            (
                "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1025",
                1024,
                (1..=1024).collect::<Vec<_>>(),
            ),
        ] {
            let res = h
                .engine
                .execute_statement_capped(
                    &s,
                    sql,
                    &[],
                    Some(RdbResultCap {
                        max_rows: Some(max_rows),
                        max_bytes: None,
                    }),
                )
                .await
                .expect(sql);
            assert!(res.truncated, "expected truncation for {sql}");
            assert_eq!(ids(&res.rows), want_ids, "capped rows mismatch for {sql}");
        }

        // Nullable vector columns must match ordinary scans across hnsw/spfresh,
        // index creation before/after inserts, mixed/all-NULL rows, and vector-to-NULL updates.
        async fn assert_null_window_parity(
            h: &RdbHarness,
            s: &RdbSessionContext,
            tbl: &str,
            case: &str,
        ) {
            let queries = [
                (
                    format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"),
                    format!(
                        "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"
                    ),
                    "StreamingSeqScan",
                ),
                (
                    format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 1 OFFSET 1"),
                    format!(
                        "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' LIMIT 1 OFFSET 1"
                    ),
                    "VectorTopK",
                ),
                (
                    format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 2"),
                    format!("SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2"),
                    "VectorTopK",
                ),
                (
                    format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1"),
                    format!(
                        "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1"
                    ),
                    "VectorTopK",
                ),
                (
                    format!(
                        "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1 OFFSET 1"
                    ),
                    format!(
                        "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1 OFFSET 1"
                    ),
                    "VectorTopK",
                ),
                (
                    format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 2"),
                    format!(
                        "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 2"
                    ),
                    "VectorTopK",
                ),
            ];
            for (sql, baseline_sql, want_plan) in queries {
                let got: Vec<_> = h.rows(s, &sql).await;
                let baseline: Vec<_> = h.rows(s, &baseline_sql).await;
                assert_eq!(got, baseline, "{case}: parity mismatch for {sql}");
                let plan = h.explain(s, &sql).await;
                assert!(
                    plan.contains(want_plan),
                    "{case}: plan mismatch for {sql}: expected {want_plan}, got {plan}"
                );
            }
        }

        for method in ["hnsw", "spfresh"] {
            for create_before in [false, true] {
                let phase = if create_before { "before" } else { "after" };
                let tbl = format!("null_docs_{method}_{phase}");
                let idx = format!("{tbl}_emb");
                h.exec(
                    &s,
                    &format!("CREATE TABLE {tbl} (id INT PRIMARY KEY, emb VECTOR(2))"),
                )
                .await;
                if create_before {
                    h.exec(
                        &s,
                        &format!("CREATE INDEX {idx} ON {tbl} USING {method} (emb vector_l2_ops)"),
                    )
                    .await;
                }
                h.exec(
                    &s,
                    &format!("INSERT INTO {tbl} VALUES (1, '[1,0]'), (2, NULL)"),
                )
                .await;
                if !create_before {
                    h.exec(
                        &s,
                        &format!("CREATE INDEX {idx} ON {tbl} USING {method} (emb vector_l2_ops)"),
                    )
                    .await;
                }
                assert_null_window_parity(&h, &s, &tbl, &format!("{method}/{phase}/mixed")).await;
                assert_eq!(
                    ids(&h
                        .exec(
                            &s,
                            &format!(
                                "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"
                            ),
                        )
                        .await
                        .rows),
                    vec![2],
                    "{method}/{phase}/mixed: NULLS FIRST LIMIT 1"
                );
                assert_eq!(
                    ids(&h
                        .exec(
                            &s,
                            &format!(
                                "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 1 OFFSET 1"
                            ),
                        )
                        .await
                        .rows),
                    vec![2],
                    "{method}/{phase}/mixed: LIMIT 1 OFFSET 1"
                );
                assert_eq!(
                    ids(&h
                        .exec(
                            &s,
                            &format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 2"),
                        )
                        .await
                        .rows),
                    vec![1, 2],
                    "{method}/{phase}/mixed: LIMIT 2"
                );
                assert_eq!(
                    ids(&h
                        .exec(
                            &s,
                            &format!(
                                "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1"
                            ),
                        )
                        .await
                        .rows),
                    vec![1],
                    "{method}/{phase}/mixed: NULLS LAST LIMIT 1"
                );

                // Vector-to-NULL update while keeping the index nonempty, then all-NULL.
                h.exec(&s, &format!("INSERT INTO {tbl} VALUES (3, '[0.5,0]')"))
                    .await;
                h.exec(&s, &format!("UPDATE {tbl} SET emb = NULL WHERE id = 3"))
                    .await;
                assert_null_window_parity(&h, &s, &tbl, &format!("{method}/{phase}/vec_to_null"))
                    .await;
                h.exec(&s, &format!("UPDATE {tbl} SET emb = NULL WHERE id = 1"))
                    .await;
                assert_null_window_parity(&h, &s, &tbl, &format!("{method}/{phase}/all_null"))
                    .await;
            }

            // Fresh all-NULL fixture and non-nullable fast-path fixture.
            let all_null = format!("all_null_{method}");
            h.exec(
                &s,
                &format!("CREATE TABLE {all_null} (id INT PRIMARY KEY, emb VECTOR(2))"),
            )
            .await;
            h.exec(
                &s,
                &format!("INSERT INTO {all_null} VALUES (1, NULL), (2, NULL)"),
            )
            .await;
            h.exec(
                &s,
                &format!(
                    "CREATE INDEX {all_null}_emb ON {all_null} USING {method} (emb vector_l2_ops)"
                ),
            )
            .await;
            assert_null_window_parity(&h, &s, &all_null, &format!("{method}/fresh_all_null")).await;

            let nn_tbl = format!("nn_docs_{method}");
            h.exec(
                &s,
                &format!("CREATE TABLE {nn_tbl} (id INT PRIMARY KEY, emb VECTOR(2) NOT NULL)"),
            )
            .await;
            h.exec(&s, &format!("INSERT INTO {nn_tbl} VALUES (1, '[1,0]')"))
                .await;
            h.exec(
                &s,
                &format!(
                    "CREATE INDEX {nn_tbl}_emb ON {nn_tbl} USING {method} (emb vector_l2_ops)"
                ),
            )
            .await;
            for sql in [
                format!("SELECT id FROM {nn_tbl} ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"),
                format!("SELECT id FROM {nn_tbl} ORDER BY emb <-> '[1,0]' LIMIT 2"),
            ] {
                let plan = h.explain(&s, &sql).await;
                assert!(
                    plan.contains("VectorTopK"),
                    "{method}: NOT NULL expected VectorTopK for {sql}, got {plan}"
                );
                assert_eq!(ids(&h.exec(&s, &sql).await.rows), vec![1]);
            }
        }

        // Distance probes that are NULL or row-dependent must decline VectorTopK and match
        // ordinary scan baselines; valid constant/bound probes keep VectorTopK and real errors.
        h.exec(
            &s,
            "CREATE TABLE probe_docs (id INT PRIMARY KEY, emb VECTOR(2), probe VECTOR(2))",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO probe_docs VALUES (1, '[3,0]', '[0,0]'), (2, '[1,0]', '[1,0]')",
        )
        .await;
        h.exec(
            &s,
            "CREATE INDEX probe_docs_emb ON probe_docs USING hnsw (emb vector_l2_ops)",
        )
        .await;

        for (sql, baseline_sql, params, expected, want_plan) in [
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> probe LIMIT 1",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> probe LIMIT 1",
                vec![],
                vec![2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY probe <-> emb LIMIT 1",
                "SELECT id FROM probe_docs WHERE true ORDER BY probe <-> emb LIMIT 1",
                vec![],
                vec![2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> NULL, id LIMIT 2",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> NULL, id LIMIT 2",
                vec![],
                vec![1, 2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY NULL <-> emb, id LIMIT 2",
                "SELECT id FROM probe_docs WHERE true ORDER BY NULL <-> emb, id LIMIT 2",
                vec![],
                vec![1, 2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> NULL::vector(2), id LIMIT 2",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> NULL::vector(2), id LIMIT 2",
                vec![],
                vec![1, 2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> $1, id LIMIT 2",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> $1, id LIMIT 2",
                vec![RdbValue::Null],
                vec![1, 2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> (CASE WHEN id = 1 THEN '[0,0]' ELSE '[1,0]' END) LIMIT 1",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> (CASE WHEN id = 1 THEN '[0,0]' ELSE '[1,0]' END) LIMIT 1",
                vec![],
                vec![2],
                "StreamingSeqScan",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> '[1,0]' LIMIT 1",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 1",
                vec![],
                vec![2],
                "VectorTopK",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY '[1,0]' <-> emb LIMIT 1",
                "SELECT id FROM probe_docs WHERE true ORDER BY '[1,0]' <-> emb LIMIT 1",
                vec![],
                vec![2],
                "VectorTopK",
            ),
            (
                "SELECT id FROM probe_docs ORDER BY emb <-> $1 LIMIT 1",
                "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> $1 LIMIT 1",
                vec![RdbValue::Vector(vec![1.0, 0.0])],
                vec![2],
                "VectorTopK",
            ),
            (
                "SELECT id FROM probe_docs p ORDER BY p.emb <-> '[1,0]' LIMIT 1",
                "SELECT id FROM probe_docs p WHERE true ORDER BY p.emb <-> '[1,0]' LIMIT 1",
                vec![],
                vec![2],
                "VectorTopK",
            ),
        ] {
            let got = ids(&h.exec_p(&s, sql, &params).await.rows);
            let baseline = ids(&h.exec_p(&s, baseline_sql, &params).await.rows);
            assert_eq!(got, baseline, "probe parity mismatch for {sql}");
            assert_eq!(got, expected, "probe rows mismatch for {sql}");
            let plan = h.explain_p(&s, sql, &params).await;
            assert!(
                plan.contains(want_plan),
                "probe plan mismatch for {sql}: expected {want_plan}, got {plan}"
            );
        }

        // Invalid qualifiers must decline VectorTopK and still fail with UndefinedColumn.
        for sql in [
            "SELECT id FROM probe_docs ORDER BY other.emb <-> '[1,0]' LIMIT 1",
            "SELECT id FROM probe_docs p ORDER BY probe_docs.emb <-> '[1,0]' LIMIT 1",
        ] {
            let plan = h.explain(&s, sql).await;
            assert!(
                plan.contains("StreamingSeqScan"),
                "invalid qualifier must decline VectorTopK for {sql}, got {plan}"
            );
            let err = h.err(&s, sql).await;
            assert_eq!(
                err.code,
                RdbErrorCode::UndefinedColumn,
                "expected UndefinedColumn for {sql}"
            );
        }

        // Real binding, malformed vector, and dimension errors must stay intact.
        let missing = h
            .engine
            .execute_statement(
                &s,
                "SELECT id FROM probe_docs ORDER BY emb <-> $1 LIMIT 1",
                &[],
            )
            .await
            .expect_err("missing bind parameter must fail");
        assert_eq!(missing.code, RdbErrorCode::InvalidTextRepresentation);
        assert!(missing.message.contains("missing bind parameter"));

        let malformed = h
            .err(
                &s,
                "SELECT id FROM probe_docs ORDER BY emb <-> 'not-a-vector' LIMIT 1",
            )
            .await;
        assert_eq!(malformed.code, RdbErrorCode::InvalidTextRepresentation);

        let dim_err = h
            .err(
                &s,
                "SELECT id FROM probe_docs ORDER BY emb <-> '[1,0,0]' LIMIT 1",
            )
            .await;
        assert_eq!(dim_err.code, RdbErrorCode::InvalidTextRepresentation);
        assert!(
            dim_err.message.contains("dimension"),
            "expected dimension error, got: {}",
            dim_err.message
        );
    }

    #[tokio::test]
    async fn vector_index_rejects_unique_and_multicolumn_definitions() {
        use contracts::slab::release_intent::RDB_VECTOR_PREFIX;

        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        h.exec(
            &s,
            "CREATE TABLE docs (id INT PRIMARY KEY, grp TEXT, emb VECTOR(2), alt VECTOR(2))",
        )
        .await;
        let db_id = h.db_id(&s);

        let unsupported_cases = [
            (
                "uq_hnsw",
                "CREATE UNIQUE INDEX uq_hnsw ON docs USING hnsw (emb vector_l2_ops)",
                "hnsw",
            ),
            (
                "uq_spfresh",
                "CREATE UNIQUE INDEX uq_spfresh ON docs USING spfresh (emb vector_l2_ops)",
                "spfresh",
            ),
            (
                "pair_hnsw",
                "CREATE INDEX pair_hnsw ON docs USING hnsw (emb, alt)",
                "hnsw",
            ),
            (
                "pair_spfresh",
                "CREATE INDEX pair_spfresh ON docs USING spfresh (emb, alt)",
                "spfresh",
            ),
            (
                "uq_pair_hnsw",
                "CREATE UNIQUE INDEX uq_pair_hnsw ON docs USING hnsw (emb, alt)",
                "hnsw",
            ),
            (
                "uq_pair_spfresh",
                "CREATE UNIQUE INDEX uq_pair_spfresh ON docs USING spfresh (emb, alt)",
                "spfresh",
            ),
        ];

        // 1. Empty table: every unsupported shape fails before catalog or vector publication.
        for (name, sql, method) in unsupported_cases {
            let err = h
                .assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
                .await;
            assert!(
                err.message.contains(method),
                "empty table {name} error should name {method}: {}",
                err.message
            );
        }
        assert!(
            h.engine.catalog().list_indexes(db_id).unwrap().is_empty(),
            "empty table rejections must not publish catalog entries"
        );
        assert!(
            h.store
                .scan_prefix(RDB_VECTOR_PREFIX, None, 10)
                .unwrap()
                .entries
                .is_empty(),
            "empty table rejections must not persist vector state"
        );

        let h = h.reopen();
        assert!(
            h.engine.catalog().list_indexes(db_id).unwrap().is_empty(),
            "catalog must remain empty after reopen"
        );
        assert!(
            h.store
                .scan_prefix(RDB_VECTOR_PREFIX, None, 10)
                .unwrap()
                .entries
                .is_empty(),
            "vector state must remain empty after reopen"
        );

        // 2. Duplicate vectors: same rejections, no catalog entry, no vector state, no OID gap.
        h.exec(
            &s,
            "INSERT INTO docs VALUES (1, 'a', '[1,0]', '[0,1]'), (2, 'a', '[1,0]', '[1,1]')",
        )
        .await;
        h.exec(&s, "CREATE INDEX anchor_btree ON docs (id, grp)")
            .await;
        let anchor_oid = h
            .engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .into_iter()
            .find(|ix| ix.name == "anchor_btree")
            .unwrap()
            .index_oid;

        for (name, sql, method) in unsupported_cases {
            let err = h
                .assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
                .await;
            assert!(
                err.message.contains(method),
                "duplicate vectors {name} error should name {method}: {}",
                err.message
            );
        }

        let h = h.reopen();
        let names_after_dup: Vec<String> = h
            .engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .into_iter()
            .map(|ix| ix.name)
            .collect();
        assert_eq!(
            names_after_dup,
            vec!["anchor_btree"],
            "duplicate vector rejections must not publish catalog entries"
        );
        assert!(
            h.store
                .scan_prefix(RDB_VECTOR_PREFIX, None, 10)
                .unwrap()
                .entries
                .is_empty(),
            "duplicate vector rejections must not persist vector state"
        );

        // Table resolution still runs before shape validation.
        let missing_err = h
            .err(
                &s,
                "CREATE UNIQUE INDEX uq_missing ON no_such_table USING hnsw (emb vector_l2_ops)",
            )
            .await;
        assert_eq!(missing_err.code, RdbErrorCode::UndefinedTable);

        // 3. Reuse rejected names for valid single-vector indexes (hnsw and spfresh).
        let mut h = h;
        for (expected_next_oid, (idx_name, method, probe_id, target_vec)) in
            (anchor_oid + 1..).zip([
                ("uq_hnsw", "hnsw", 3, "[0,2]"),
                ("pair_spfresh", "spfresh", 4, "[0,3]"),
            ])
        {
            h.exec(
                &s,
                &format!("CREATE INDEX {idx_name} ON docs USING {method} (emb vector_l2_ops)"),
            )
            .await;
            let created = h
                .engine
                .catalog()
                .list_indexes(db_id)
                .unwrap()
                .into_iter()
                .find(|ix| ix.name == idx_name)
                .unwrap();
            assert_eq!(
                created.index_oid, expected_next_oid,
                "rejected CREATE INDEX statements must not consume OIDs"
            );

            // Existing name resolution and IF NOT EXISTS stay intact on duplicate names.
            h.exec(
                &s,
                &format!(
                    "CREATE UNIQUE INDEX IF NOT EXISTS {idx_name} ON docs USING {method} (emb vector_l2_ops)"
                ),
            )
            .await;
            let dup_err = h
                .err(
                    &s,
                    &format!(
                        "CREATE UNIQUE INDEX {idx_name} ON docs USING {method} (emb vector_l2_ops)"
                    ),
                )
                .await;
            assert_eq!(dup_err.code, RdbErrorCode::DuplicateObject);

            // Indexed reads reflect both INSERT and UPDATE across reopen.
            h.exec(
                &s,
                &format!("INSERT INTO docs VALUES ({probe_id}, 'b', '[0,1]', '[0,0]')"),
            )
            .await;
            h.exec(
                &s,
                &format!("UPDATE docs SET emb = '{target_vec}' WHERE id = {probe_id}"),
            )
            .await;
            h = h.reopen();

            let query = format!("SELECT id FROM docs ORDER BY emb <-> '{target_vec}' LIMIT 1");
            let plan = h.explain(&s, &query).await;
            assert!(
                plan.contains("VectorTopK"),
                "{method} expected VectorTopK plan, got: {plan}"
            );
            let rows = h.exec(&s, &query).await.rows;
            assert_eq!(
                rows.iter().map(|r| r.values.clone()).collect::<Vec<_>>(),
                vec![vec![I4(probe_id)]],
                "{method} indexed read after insert+update+reopen"
            );

            h.exec(&s, &format!("DROP INDEX {idx_name}")).await;
        }

        // 4. Composite B-tree stays valid and unique B-tree duplicates still raise 23505.
        h.exec(&s, "CREATE INDEX btree_pair ON docs (grp, id)")
            .await;
        h.assert_err_state(
            &s,
            "CREATE UNIQUE INDEX btree_uq ON docs (grp)",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;
        h.exec(
            &s,
            "CREATE TABLE btree_uq_docs (id INT PRIMARY KEY, code TEXT)",
        )
        .await;
        h.exec(
            &s,
            "CREATE UNIQUE INDEX btree_uq_ok ON btree_uq_docs (code)",
        )
        .await;
        h.exec(&s, "INSERT INTO btree_uq_docs VALUES (1, 'k1')")
            .await;
        h.assert_err_state(
            &s,
            "INSERT INTO btree_uq_docs VALUES (2, 'k1')",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;
    }
}

mod catalog_constraints {
    use crate::support::{RdbHarness, col_names, row_values, t};
    use RdbValue::{Int4 as I4, Null};
    use contracts::rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue};

    #[tokio::test]
    async fn drop_index_protects_last_unique_constraint_backing_index() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // 1. Column-level UNIQUE: DROP INDEX (with and without IF EXISTS) must fail with 2BP01,
        // leave metadata intact, and keep enforcing uniqueness and NULL semantics after reopen.
        h.exec(
            &s,
            "CREATE TABLE u (id INT PRIMARY KEY, code INT UNIQUE, note TEXT)",
        )
        .await;
        h.exec(&s, "INSERT INTO u VALUES (1, 7, 'a')").await;

        let db_id = h.db_id(&s);
        let tbl_before = h.table(db_id, "public", "u");
        let indexes_before = h.engine.catalog().list_indexes(db_id).unwrap();

        for drop_sql in ["DROP INDEX u_code_key", "DROP INDEX IF EXISTS u_code_key"] {
            h.assert_err_state(
                &s,
                drop_sql,
                RdbErrorCode::DependentObjectsStillExist,
                "2BP01",
            )
            .await;
        }

        assert_eq!(h.table(db_id, "public", "u"), tbl_before);
        assert_eq!(
            h.engine.catalog().list_indexes(db_id).unwrap(),
            indexes_before
        );

        let h = h.reopen();
        assert_eq!(
            h.engine.catalog().list_indexes(db_id).unwrap(),
            indexes_before
        );
        h.assert_err_state(
            &s,
            "INSERT INTO u VALUES (2, 7, 'dup')",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;
        h.exec(&s, "INSERT INTO u VALUES (2, 8, 'distinct')").await;
        h.exec(&s, "INSERT INTO u VALUES (3, NULL, 'null-1')").await;
        h.exec(&s, "INSERT INTO u VALUES (4, NULL, 'null-2')").await;

        // 2. Named composite UNIQUE: non-unique, reordered, and `_key`-named independent indexes.
        h.exec(
            &s,
            "CREATE TABLE u_comp (id INT PRIMARY KEY, a INT, b INT, tag INT, CONSTRAINT uq_ab UNIQUE (a, b))",
        )
        .await;
        h.exec(&s, "INSERT INTO u_comp VALUES (1, 10, 20, 100)")
            .await;
        let err = h
            .assert_err_state(
                &s,
                "DROP INDEX uq_ab",
                RdbErrorCode::DependentObjectsStillExist,
                "2BP01",
            )
            .await;
        assert!(
            err.message.contains("uq_ab"),
            "expected constraint name in error: {}",
            err.message
        );

        // Independent unique index using `_key` suffix must still be droppable.
        h.exec(&s, "CREATE UNIQUE INDEX u_comp_tag_key ON u_comp (tag)")
            .await;
        h.exec(&s, "DROP INDEX u_comp_tag_key").await;

        // Non-unique and differently ordered unique indexes must not satisfy (a, b) coverage.
        h.exec(&s, "CREATE INDEX u_comp_ab_nonuniq ON u_comp (a, b)")
            .await;
        h.assert_err_code(
            &s,
            "DROP INDEX uq_ab",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;
        h.exec(&s, "DROP INDEX u_comp_ab_nonuniq").await;
        h.exec(&s, "CREATE UNIQUE INDEX u_comp_ba ON u_comp (b, a)")
            .await;
        h.assert_err_code(
            &s,
            "DROP INDEX uq_ab",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;
        h.exec(&s, "DROP INDEX u_comp_ba").await;

        // Duplicate exact-order coverage lets the first drop succeed while protecting the last one.
        h.exec(&s, "CREATE UNIQUE INDEX u_comp_ab_alt ON u_comp (a, b)")
            .await;
        h.exec(&s, "DROP INDEX uq_ab").await;
        h.assert_err_code(
            &s,
            "DROP INDEX u_comp_ab_alt",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;
        h.assert_err_state(
            &s,
            "INSERT INTO u_comp VALUES (2, 10, 20, 200)",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;
        h.exec(&s, "INSERT INTO u_comp VALUES (2, 10, NULL, 200)")
            .await;
        h.exec(&s, "INSERT INTO u_comp VALUES (3, 10, NULL, 201)")
            .await;

        // 3. Reused index adopted by ALTER TABLE ADD CONSTRAINT survives table rename via table_oid.
        h.exec(&s, "CREATE TABLE u_reused (id INT PRIMARY KEY, code INT)")
            .await;
        h.exec(&s, "CREATE UNIQUE INDEX custom_code_idx ON u_reused (code)")
            .await;
        h.exec(
            &s,
            "ALTER TABLE u_reused ADD CONSTRAINT uq_reused_code UNIQUE (code)",
        )
        .await;
        h.exec(&s, "INSERT INTO u_reused VALUES (1, 42)").await;
        let reused_err = h
            .assert_err_state(
                &s,
                "DROP INDEX custom_code_idx",
                RdbErrorCode::DependentObjectsStillExist,
                "2BP01",
            )
            .await;
        assert!(
            reused_err.message.contains("uq_reused_code"),
            "expected reused constraint name in error: {}",
            reused_err.message
        );
        h.exec(&s, "ALTER TABLE u_reused RENAME TO u_reused_renamed")
            .await;
        h.assert_err_code(
            &s,
            "DROP INDEX custom_code_idx",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;
        let h = h.reopen();
        h.assert_err_state(
            &s,
            "INSERT INTO u_reused_renamed VALUES (2, 42)",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;

        // 4. Same-named independent index in another schema is isolated by table identity.
        h.exec(&s, "CREATE SCHEMA other").await;
        h.exec(&s, "CREATE TABLE other.u (id INT PRIMARY KEY, code INT)")
            .await;
        h.exec(&s, "CREATE UNIQUE INDEX u_code_key ON other.u (code)")
            .await;
        h.exec(&s, "DROP INDEX other.u_code_key").await;
        h.assert_err_code(
            &s,
            "DROP INDEX public.u_code_key",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;

        // 5. Inline/table-level UNIQUE on composite PK vs single-column PK control.
        let mut h = h;
        let uv = RdbErrorCode::UniqueViolation;
        let dep = RdbErrorCode::DependentObjectsStillExist;
        for (tbl, cols, has_ix) in [
            ("c_in", "(a INT UNIQUE, b INT, PRIMARY KEY(a,b))", true),
            ("c_tl", "(a INT, b INT, PRIMARY KEY(a,b), UNIQUE(a))", true),
            ("s_pk", "(a INT PRIMARY KEY UNIQUE, b INT)", false),
        ] {
            let (ix, alt) = (format!("{tbl}_a_key"), format!("{tbl}_a_alt"));
            let ins = |v: &str| format!("INSERT INTO {tbl} VALUES ({v})");
            h.exec(&s, &format!("CREATE TABLE {tbl} {cols}")).await;
            let oid = h.table(db_id, "public", tbl).table_oid;
            h.exec(&s, &ins("1,1")).await;
            h.assert_err_state(&s, &ins("1,2"), uv, "23505").await;
            let rows = h.exec(&s, &format!("SELECT a, b FROM {tbl}")).await;
            assert_eq!(row_values(rows), vec![vec![I4(1), I4(1)]]);
            let ixs = h.engine.catalog().list_indexes_for_table(db_id, oid);
            let got: Vec<_> = ixs.unwrap().into_iter().map(|i| i.name).collect();
            assert_eq!(got, if has_ix { vec![ix.clone()] } else { vec![] });
            h.exec(&s, &ins("2,1")).await;
            let (d_ix, d_alt) = (format!("DROP INDEX {ix}"), format!("DROP INDEX {alt}"));
            if has_ix {
                h.assert_err_state(&s, &d_ix, dep, "2BP01").await;
            }
            h.exec(&s, &format!("CREATE UNIQUE INDEX {alt} ON {tbl}(a)"))
                .await;
            if has_ix {
                h.exec(&s, &d_ix).await;
                h.assert_err_state(&s, &d_alt, dep, "2BP01").await;
            } else {
                h.exec(&s, &d_alt).await;
            }
            h = h.reopen();
            h.assert_err_state(&s, &ins("1,3"), uv, "23505").await;
        }
    }

    #[tokio::test]
    async fn concurrently_index_ddl_is_rejected_before_catalog_mutation() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        let db_id = h.db_id(&s);

        h.exec(&s, "CREATE TABLE t (id INT PRIMARY KEY, k INT)")
            .await;
        h.exec(&s, "INSERT INTO t VALUES (1, 10)").await;

        // 1. Rejected CREATE [UNIQUE] INDEX CONCURRENTLY leaves the index name unused.
        for sql in [
            "CREATE INDEX CONCURRENTLY ix ON t (k)",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix ON t (k)",
            "CREATE UNIQUE INDEX CONCURRENTLY ix ON t (k)",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix ON t (k)",
            "CREATE INDEX concurrently ix ON t (k)",
        ] {
            h.assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
                .await;
        }
        assert!(
            !h.engine
                .catalog()
                .list_indexes(db_id)
                .unwrap()
                .iter()
                .any(|ix| ix.name == "ix"),
            "rejected CREATE INDEX CONCURRENTLY must not create catalog entry"
        );

        // 2. Ordinary CREATE UNIQUE INDEX succeeds using the unallocated name.
        h.exec(&s, "CREATE UNIQUE INDEX ix ON t (k)").await;

        // 3. Rejected DROP INDEX CONCURRENTLY preserves the index and its uniqueness constraint.
        for sql in [
            "DROP INDEX CONCURRENTLY ix",
            "DROP INDEX CONCURRENTLY IF EXISTS ix",
            "DROP INDEX concurrently ix",
        ] {
            h.assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
                .await;
        }
        assert!(
            h.engine
                .catalog()
                .list_indexes(db_id)
                .unwrap()
                .iter()
                .any(|ix| ix.name == "ix"),
            "rejected DROP INDEX CONCURRENTLY must keep catalog entry"
        );
        h.assert_err_state(
            &s,
            "INSERT INTO t VALUES (2, 10)",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;

        // 4. Ordinary DROP INDEX succeeds and releases uniqueness enforcement.
        h.exec(&s, "DROP INDEX ix").await;
        h.exec(&s, "INSERT INTO t VALUES (2, 10)").await;
        h.exec(&s, "CREATE INDEX ix ON t (k)").await;
        h.exec(&s, "DROP INDEX ix").await;
    }

    #[tokio::test]
    async fn drop_column_rejects_and_preserves_rows_keys_indexes_and_reopen() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // 1. Three distinct same-type columns: drop middle column, read back, append column.
        h.exec(&s, "CREATE TABLE cols3 (a TEXT, b TEXT, c TEXT)")
            .await;
        h.exec(
            &s,
            "INSERT INTO cols3 (a, b, c) VALUES ('alpha', 'beta', 'gamma')",
        )
        .await;

        h.assert_err_state(
            &s,
            "ALTER TABLE cols3 DROP COLUMN b",
            RdbErrorCode::FeatureNotSupported,
            "0A000",
        )
        .await;

        let r_star = h.exec(&s, "SELECT * FROM cols3").await;
        assert_eq!(col_names(&r_star), vec!["a", "b", "c"]);
        assert_eq!(r_star.rows.len(), 1);
        assert_eq!(
            r_star.rows[0].values,
            vec![t("alpha"), t("beta"), t("gamma")]
        );
        let r_reordered = h.exec(&s, "SELECT c, a, b FROM cols3").await;
        assert_eq!(
            r_reordered.rows[0].values,
            vec![t("gamma"), t("alpha"), t("beta")]
        );

        h.exec(&s, "ALTER TABLE cols3 ADD COLUMN d TEXT").await;
        let r_after_add = h.exec(&s, "SELECT a, b, c, d FROM cols3").await;
        assert_eq!(col_names(&r_after_add), vec!["a", "b", "c", "d"]);
        assert_eq!(
            r_after_add.rows[0].values,
            vec![t("alpha"), t("beta"), t("gamma"), Null]
        );

        assert_eq!(
            h.err(&s, "ALTER TABLE cols3 DROP COLUMN missing_col")
                .await
                .code,
            RdbErrorCode::UndefinedColumn
        );
        h.exec(&s, "ALTER TABLE cols3 DROP COLUMN IF EXISTS missing_col")
            .await;

        let h = h.reopen();
        let r_reopen = h.exec(&s, "SELECT a, b, c, d FROM cols3").await;
        assert_eq!(col_names(&r_reopen), vec!["a", "b", "c", "d"]);
        assert_eq!(
            r_reopen.rows[0].values,
            vec![t("alpha"), t("beta"), t("gamma"), Null]
        );

        // 2. Column preceding PK, PK column, unique column, and indexed column across reopen.
        let mut h = h;
        h.exec(
            &s,
            "CREATE TABLE guarded (lead TEXT NOT NULL, id INT4 PRIMARY KEY, email TEXT UNIQUE NOT NULL, tag TEXT NOT NULL)",
        )
        .await;
        h.exec(&s, "CREATE INDEX idx_guarded_tag ON guarded (tag)")
            .await;
        h.exec(
            &s,
            "INSERT INTO guarded (lead, id, email, tag) VALUES ('l1', 1, 'a@x.io', 't1'), ('l2', 2, 'b@x.io', 't2')",
        )
        .await;

        for (idx, col, label) in [
            (0, "lead", "before-pk"),
            (1, "id", "pk"),
            (2, "email", "unique"),
            (3, "tag", "indexed"),
        ] {
            let e = h
                .err(&s, &format!("ALTER TABLE guarded DROP COLUMN {col}"))
                .await;
            assert_eq!(e.code, RdbErrorCode::FeatureNotSupported, "{label}");

            let next_id = 10 + idx;
            h.exec(
                &s,
                &format!(
                    "INSERT INTO guarded (lead, id, email, tag) VALUES ('ok{idx}', {next_id}, 'u{idx}@x.io', 'k{idx}')"
                ),
            )
            .await;
            h = h.reopen();

            let star = h.exec(&s, "SELECT * FROM guarded WHERE id = 2").await;
            assert_eq!(
                col_names(&star),
                vec!["lead", "id", "email", "tag"],
                "{label}"
            );
            assert_eq!(
                star.rows[0].values,
                vec![t("l2"), I4(2), t("b@x.io"), t("t2")],
                "{label}"
            );
            let pk_dup = h
                .err(
                    &s,
                    "INSERT INTO guarded (lead, id, email, tag) VALUES ('x', 1, 'fresh@x.io', 'tx')",
                )
                .await;
            assert_eq!(pk_dup.code, RdbErrorCode::UniqueViolation, "{label} pk");
            let uq_dup = h
                .err(
                    &s,
                    "INSERT INTO guarded (lead, id, email, tag) VALUES ('x', 999, 'a@x.io', 'tx')",
                )
                .await;
            assert_eq!(uq_dup.code, RdbErrorCode::UniqueViolation, "{label} unique");
            let by_idx = h
                .exec(
                    &s,
                    &format!("SELECT id, lead, email, tag FROM guarded WHERE tag = 'k{idx}'"),
                )
                .await;
            assert_eq!(
                by_idx.rows[0].values,
                vec![
                    I4(next_id),
                    t(&format!("ok{idx}")),
                    t(&format!("u{idx}@x.io")),
                    t(&format!("k{idx}")),
                ],
                "{label} indexed read"
            );
        }
    }

    #[tokio::test]
    async fn drop_schema_restricts_nonempty_and_preserves_cascade_controls_across_reopen() {
        use contracts::table::MAX_TRANSACT_WRITE_ITEMS;
        use rdb::catalog::TableConstraint;

        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        let schema_oid = async |h: &RdbHarness, name: &str| -> Option<i32> {
            let res = h
                .exec(
                    &s,
                    &format!("SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = '{name}'"),
                )
                .await;
            res.rows.first().and_then(|r| match r.values[0] {
                I4(v) => Some(v),
                _ => None,
            })
        };
        let rel_exists = async |h: &RdbHarness, nsp_oid: i32, rel: &str, kind: &str| -> bool {
            let res = h
                .exec(
                    &s,
                    &format!(
                        "SELECT relname FROM pg_catalog.pg_class WHERE relnamespace = {nsp_oid} AND relname = '{rel}' AND relkind = '{kind}'"
                    ),
                )
                .await;
            !res.rows.is_empty()
        };

        h.exec(&s, "CREATE SCHEMA app").await;
        let db_id = h.db_id(&s);
        h.exec(
            &s,
            "CREATE TABLE app.items (id INT4 PRIMARY KEY, label TEXT NOT NULL)",
        )
        .await;
        h.exec(&s, "CREATE INDEX idx_items_label ON app.items (label)")
            .await;
        h.exec(
            &s,
            "INSERT INTO app.items (id, label) VALUES (1, 'one'), (2, 'two')",
        )
        .await;
        h.exec(&s, "CREATE TABLE public.live_parent (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO public.live_parent (id) VALUES (10)")
            .await;
        h.exec(&s, "CREATE TABLE app.p1 (id INT PRIMARY KEY)").await;
        h.exec(&s, "CREATE TABLE app.p2 (id INT PRIMARY KEY)").await;
        h.exec(&s, "INSERT INTO app.p1 (id) VALUES (1)").await;
        h.exec(&s, "INSERT INTO app.p2 (id) VALUES (2)").await;
        h.exec(
            &s,
            "CREATE TABLE public.shared_child (id INT PRIMARY KEY, p1_id INT REFERENCES app.p1(id), p2_id INT REFERENCES app.p2(id), live_id INT REFERENCES public.live_parent(id))",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO public.shared_child (id, p1_id, p2_id, live_id) VALUES (100, 1, 2, 10)",
        )
        .await;
        let oid = schema_oid(&h, "app").await.expect("app schema exists");
        let shared_before = h.table(db_id, "public", "shared_child");
        let shared_fks_before = shared_before.constraints.len();
        assert_eq!(shared_fks_before, 3);

        for sql in [
            "DROP SCHEMA app",
            "DROP SCHEMA app RESTRICT",
            "DROP SCHEMA IF EXISTS app",
            "DROP SCHEMA IF EXISTS app RESTRICT",
        ] {
            h.assert_err_state(&s, sql, RdbErrorCode::DependentObjectsStillExist, "2BP01")
                .await;
            assert_eq!(schema_oid(&h, "app").await, Some(oid), "{sql}");
            assert!(rel_exists(&h, oid, "items", "r").await, "{sql} table");
            assert!(rel_exists(&h, oid, "p1", "r").await, "{sql} p1");
            assert!(rel_exists(&h, oid, "p2", "r").await, "{sql} p2");
            assert!(
                rel_exists(&h, oid, "idx_items_label", "i").await,
                "{sql} index"
            );
            let rows = h
                .exec(&s, "SELECT id, label FROM app.items ORDER BY id")
                .await;
            assert_eq!(rows.rows.len(), 2, "{sql} rows");
            let idx_rows = h
                .exec(&s, "SELECT id FROM app.items WHERE label = 'two'")
                .await;
            assert_eq!(idx_rows.rows[0].values, vec![I4(2)], "{sql} index read");
            assert_eq!(
                h.table(db_id, "public", "shared_child").constraints,
                shared_before.constraints,
                "{sql} shared_child constraints"
            );
            assert_eq!(
                h.exec(
                    &s,
                    "SELECT id, p1_id, p2_id, live_id FROM public.shared_child ORDER BY id"
                )
                .await
                .rows[0]
                    .values,
                vec![I4(100), I4(1), I4(2), I4(10)],
                "{sql} shared_child row"
            );
        }

        // Empty schema and missing + IF EXISTS controls.
        for (setup, drop_sql) in [
            (
                Some("CREATE SCHEMA empty_default"),
                "DROP SCHEMA empty_default",
            ),
            (
                Some("CREATE SCHEMA empty_restrict"),
                "DROP SCHEMA empty_restrict RESTRICT",
            ),
            (None, "DROP SCHEMA IF EXISTS missing_schema"),
            (None, "DROP SCHEMA IF EXISTS missing_schema RESTRICT"),
        ] {
            if let Some(sql) = setup {
                h.exec(&s, sql).await;
            }
            h.exec(&s, drop_sql).await;
        }
        assert_eq!(schema_oid(&h, "empty_default").await, None);
        assert_eq!(schema_oid(&h, "empty_restrict").await, None);
        h.assert_err_code(
            &s,
            "DROP SCHEMA missing_schema",
            RdbErrorCode::InvalidSchemaName,
        )
        .await;

        // Oversized atomic DROP SCHEMA CASCADE plan (> MAX_TRANSACT_WRITE_ITEMS) must reject before
        // any reclamation or catalog mutation, surviving reopen.
        h.exec(&s, "CREATE SCHEMA big_app").await;
        h.exec(&s, "CREATE TABLE big_app.p (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO big_app.p (id) VALUES (1)").await;
        h.exec(
            &s,
            "CREATE TABLE public.big_c (id INT PRIMARY KEY, pid INT REFERENCES big_app.p(id))",
        )
        .await;
        h.exec(&s, "INSERT INTO public.big_c (id, pid) VALUES (1, 1)")
            .await;
        for i in 0..(MAX_TRANSACT_WRITE_ITEMS - 2) {
            h.exec(
                &s,
                &format!("CREATE TABLE big_app.t_{i} (id INT PRIMARY KEY)"),
            )
            .await;
        }
        let big_oid = schema_oid(&h, "big_app").await.expect("big_app exists");
        let big_c_before = h.table(db_id, "public", "big_c");
        h.assert_err_state(
            &s,
            "DROP SCHEMA big_app CASCADE",
            RdbErrorCode::FeatureNotSupported,
            "0A000",
        )
        .await;
        let h = h.reopen();
        assert_eq!(schema_oid(&h, "big_app").await, Some(big_oid));
        assert!(rel_exists(&h, big_oid, "p", "r").await);
        assert_eq!(
            h.exec(&s, "SELECT id FROM big_app.p").await.rows[0].values,
            vec![I4(1)]
        );
        assert_eq!(
            h.exec(&s, "SELECT id, pid FROM public.big_c").await.rows[0].values,
            vec![I4(1), I4(1)]
        );
        assert_eq!(
            h.table(db_id, "public", "big_c").constraints,
            big_c_before.constraints
        );

        // Simulated concurrent catalog update (stale cached index payload) causes DROP SCHEMA CASCADE
        // to fail 40001 with zero reclamation or dependent FK removal.
        // Warm index cache under live epoch before bypassing epoch bump directly in storage.
        let stale_ix_ts = h.bump_index_ts_raw(db_id, "app", "idx_items_label", 1, None);
        h.assert_err_state(
            &s,
            "DROP SCHEMA app CASCADE",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        let h = h.reopen();
        assert_eq!(schema_oid(&h, "app").await, Some(oid));
        assert_eq!(
            h.engine
                .catalog()
                .list_indexes(db_id)
                .unwrap()
                .into_iter()
                .find(|ix| ix.schema_name == "app" && ix.name == "idx_items_label")
                .unwrap()
                .created_at_ms,
            stale_ix_ts
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM app.items WHERE label = 'two'")
                .await
                .rows[0]
                .values,
            vec![I4(2)]
        );
        assert_eq!(
            h.table(db_id, "public", "shared_child").constraints,
            shared_before.constraints
        );

        // Explicit CASCADE cleanup removes dropped schema objects and coalesces incoming FK removals
        // on surviving children (bumping schema_version once) while preserving unrelated live FKs.
        h.exec(&s, "DROP SCHEMA app CASCADE").await;
        assert_eq!(schema_oid(&h, "app").await, None);
        assert!(!rel_exists(&h, oid, "items", "r").await);
        assert!(!rel_exists(&h, oid, "idx_items_label", "i").await);
        assert!(!rel_exists(&h, oid, "p1", "r").await);
        assert!(!rel_exists(&h, oid, "p2", "r").await);

        let shared_after = h.table(db_id, "public", "shared_child");
        assert_eq!(
            shared_after.schema_version,
            shared_before.schema_version + 1,
            "coalesced FK removal must advance surviving child schema_version once"
        );
        assert_eq!(shared_after.constraints.len(), 1);
        assert!(matches!(
            &shared_after.constraints[0],
            TableConstraint::ForeignKey {
                ref_schema,
                ref_table,
                ..
            } if ref_schema.eq_ignore_ascii_case("public") && ref_table.eq_ignore_ascii_case("live_parent")
        ));
        h.exec(
            &s,
            "INSERT INTO public.shared_child (id, p1_id, p2_id, live_id) VALUES (101, 42, 99, 10)",
        )
        .await;
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO public.shared_child (id, p1_id, p2_id, live_id) VALUES (102, 42, 99, 999)",
            )
            .await
            .code,
            RdbErrorCode::ForeignKeyViolation
        );

        // Reopen, recreate dropped schema and parent names (empty), and verify no stale FK hijack.
        let h = h.reopen();
        assert_eq!(schema_oid(&h, "app").await, None);
        h.exec(&s, "CREATE SCHEMA app").await;
        h.exec(
            &s,
            "CREATE TABLE app.items (id INT4 PRIMARY KEY, label TEXT NOT NULL)",
        )
        .await;
        h.exec(&s, "CREATE INDEX idx_items_label ON app.items (label)")
            .await;
        h.exec(&s, "INSERT INTO app.items (id, label) VALUES (9, 'fresh')")
            .await;
        h.exec(&s, "CREATE TABLE app.p1 (id INT PRIMARY KEY)").await;
        h.exec(&s, "CREATE TABLE app.p2 (id INT PRIMARY KEY)").await;
        h.exec(
            &s,
            "INSERT INTO public.shared_child (id, p1_id, p2_id, live_id) VALUES (103, 777, 888, 10)",
        )
        .await;
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO public.shared_child (id, p1_id, p2_id, live_id) VALUES (104, 777, 888, 999)",
            )
            .await
            .code,
            RdbErrorCode::ForeignKeyViolation
        );

        let h = h.reopen();
        let new_oid = schema_oid(&h, "app").await.expect("recreated app schema");
        assert!(rel_exists(&h, new_oid, "items", "r").await);
        assert!(rel_exists(&h, new_oid, "idx_items_label", "i").await);
        let rows = h
            .exec(&s, "SELECT id, label FROM app.items WHERE label = 'fresh'")
            .await;
        assert_eq!(rows.rows[0].values, vec![I4(9), t("fresh")]);
        assert_eq!(
            h.exec(
                &s,
                "SELECT id, p1_id, p2_id, live_id FROM public.shared_child ORDER BY id"
            )
            .await
            .rows
            .into_iter()
            .map(|r| r.values)
            .collect::<Vec<_>>(),
            vec![
                vec![I4(100), I4(1), I4(2), I4(10)],
                vec![I4(101), I4(42), I4(99), I4(10)],
                vec![I4(103), I4(777), I4(888), I4(10)],
            ]
        );
    }

    #[tokio::test]
    async fn rename_column_preserves_indexes_constraints_and_rejects_check_refs() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // 1. Implicit UNIQUE + PK + ON CONFLICT + indexed read + delete across reopen.
        h.exec(
            &s,
            "CREATE TABLE users_ren (id INT PRIMARY KEY, email TEXT UNIQUE NOT NULL, note TEXT)",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO users_ren (id, email, note) VALUES (1, 'a@x.io', 'orig')",
        )
        .await;
        h.exec(
            &s,
            "ALTER TABLE users_ren RENAME COLUMN email TO contact_email",
        )
        .await;

        h.assert_err_state(
            &s,
            "INSERT INTO users_ren (id, contact_email, note) VALUES (2, 'a@x.io', 'dup')",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO users_ren (id, contact_email, note) VALUES (3, 'b@x.io', 'distinct')",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO users_ren (id, contact_email, note) VALUES (4, 'a@x.io', 'upsert') \
             ON CONFLICT (contact_email) DO UPDATE SET note = EXCLUDED.note",
        )
        .await;
        let upserted = h
            .exec(
                &s,
                "SELECT id, contact_email, note FROM users_ren WHERE contact_email = 'a@x.io'",
            )
            .await;
        assert_eq!(
            row_values(upserted),
            vec![vec![I4(1), t("a@x.io"), t("upsert")]]
        );

        let h = h.reopen();
        let plan = h
            .explain(
                &s,
                "SELECT id, contact_email FROM users_ren WHERE contact_email = 'a@x.io'",
            )
            .await;
        assert!(
            plan.contains("BTreeIndexPoint"),
            "expected index point lookup on renamed unique column, got: {plan}"
        );
        let read = h
            .exec(
                &s,
                "SELECT id, contact_email, note FROM users_ren WHERE contact_email = 'a@x.io'",
            )
            .await;
        assert_eq!(
            row_values(read),
            vec![vec![I4(1), t("a@x.io"), t("upsert")]]
        );
        h.exec(&s, "DELETE FROM users_ren WHERE contact_email = 'a@x.io'")
            .await;
        let after_del = h
            .exec(
                &s,
                "SELECT id FROM users_ren WHERE contact_email = 'a@x.io'",
            )
            .await;
        assert!(after_del.rows.is_empty());
        // Re-inserting the deleted unique value must succeed after index cleanup.
        h.exec(
            &s,
            "INSERT INTO users_ren (id, contact_email, note) VALUES (5, 'a@x.io', 'reinserted')",
        )
        .await;
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO users_ren (id, contact_email, note) VALUES (6, 'a@x.io', 'dup2')",
            )
            .await
            .code,
            RdbErrorCode::UniqueViolation
        );

        // 2. Explicit index, composite unique key, named PK, and cross-table FK.
        h.exec(
            &s,
            "CREATE TABLE parent_ren (pid INT, tenant TEXT NOT NULL, tag TEXT NOT NULL, \
             PRIMARY KEY (pid), UNIQUE (tenant, tag))",
        )
        .await;
        h.exec(&s, "CREATE INDEX idx_parent_ren_tag ON parent_ren (tag)")
            .await;
        h.exec(
            &s,
            "CREATE TABLE child_ren (cid INT PRIMARY KEY, p_tenant TEXT NOT NULL, p_tag TEXT NOT NULL, \
             FOREIGN KEY (p_tenant, p_tag) REFERENCES parent_ren (tenant, tag))",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO parent_ren (pid, tenant, tag) VALUES (1, 't1', 'alpha')",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO child_ren (cid, p_tenant, p_tag) VALUES (10, 't1', 'alpha')",
        )
        .await;
        h.exec(&s, "ALTER TABLE parent_ren RENAME COLUMN pid TO parent_id")
            .await;
        h.exec(&s, "ALTER TABLE parent_ren RENAME COLUMN tenant TO org")
            .await;
        h.exec(&s, "ALTER TABLE parent_ren RENAME COLUMN tag TO label")
            .await;
        h.exec(&s, "ALTER TABLE child_ren RENAME COLUMN p_tag TO c_label")
            .await;

        let h = h.reopen();
        // Composite unique enforcement + distinct acceptance.
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO parent_ren (parent_id, org, label) VALUES (2, 't1', 'alpha')",
            )
            .await
            .code,
            RdbErrorCode::UniqueViolation
        );
        h.exec(
            &s,
            "INSERT INTO parent_ren (parent_id, org, label) VALUES (2, 't1', 'beta')",
        )
        .await;
        // PK uniqueness + ON CONFLICT on renamed PK.
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO parent_ren (parent_id, org, label) VALUES (1, 't2', 'gamma')",
            )
            .await
            .code,
            RdbErrorCode::UniqueViolation
        );
        // Changing a referenced renamed composite key via ON CONFLICT DO UPDATE is rejected (23503);
        // updating an unreferenced row succeeds.
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO parent_ren (parent_id, org, label) VALUES (1, 't1', 'updated') \
                 ON CONFLICT (parent_id) DO UPDATE SET label = EXCLUDED.label",
            )
            .await
            .code,
            RdbErrorCode::ForeignKeyViolation
        );
        h.exec(
            &s,
            "INSERT INTO parent_ren (parent_id, org, label) VALUES (3, 't1', 'gamma')",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO parent_ren (parent_id, org, label) VALUES (3, 't1', 'updated') \
             ON CONFLICT (parent_id) DO UPDATE SET label = EXCLUDED.label",
        )
        .await;
        // Explicit secondary index scan + delete cleanup on renamed column.
        let idx_plan = h
            .explain(
                &s,
                "SELECT parent_id, org, label FROM parent_ren WHERE label = 'beta'",
            )
            .await;
        assert!(
            idx_plan.contains("BTreeIndex"),
            "expected index scan on renamed explicit index column, got: {idx_plan}"
        );
        let idx_rows = h
            .exec(
                &s,
                "SELECT parent_id, org, label FROM parent_ren WHERE label = 'beta'",
            )
            .await;
        assert_eq!(row_values(idx_rows), vec![vec![I4(2), t("t1"), t("beta")]]);
        h.exec(&s, "DELETE FROM parent_ren WHERE label = 'beta'")
            .await;
        assert!(
            h.exec(&s, "SELECT parent_id FROM parent_ren WHERE label = 'beta'",)
                .await
                .rows
                .is_empty()
        );
        // Foreign key referencing renamed composite unique key still validates both ways.
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO child_ren (cid, p_tenant, c_label) VALUES (11, 't1', 'missing')",
            )
            .await
            .code,
            RdbErrorCode::ForeignKeyViolation
        );
        h.exec(
            &s,
            "INSERT INTO child_ren (cid, p_tenant, c_label) VALUES (12, 't1', 'updated')",
        )
        .await;
        // Every catalog index entry must resolve to a positive attnum (no 0).
        let pg_idx = h.exec(&s, "SELECT indkey FROM pg_catalog.pg_index").await;
        for row in &pg_idx.rows {
            if let RdbValue::Array(keys) = &row.values[0] {
                assert!(
                    keys.iter().all(|k| !matches!(k, RdbValue::Int2(0))),
                    "found unresolved indkey 0 in pg_index: {keys:?}"
                );
            }
        }

        // 3. Vector index maintenance across column rename and reopen.
        h.exec(
            &s,
            "CREATE TABLE docs_ren (id INT PRIMARY KEY, emb VECTOR(2))",
        )
        .await;
        h.exec(
            &s,
            "CREATE INDEX docs_ren_emb_idx ON docs_ren USING hnsw (emb vector_l2_ops)",
        )
        .await;
        h.exec(&s, "INSERT INTO docs_ren VALUES (1, '[1.0, 0.0]')")
            .await;
        h.exec(&s, "ALTER TABLE docs_ren RENAME COLUMN emb TO vec")
            .await;
        h.exec(&s, "INSERT INTO docs_ren VALUES (2, '[0.0, 1.0]')")
            .await;
        h.exec(&s, "UPDATE docs_ren SET vec = '[0.95, 0.0]' WHERE id = 2")
            .await;
        let h = h.reopen();
        let vplan = h
            .explain(
                &s,
                "SELECT id FROM docs_ren ORDER BY vec <-> '[0.9, 0.0]' LIMIT 1",
            )
            .await;
        assert!(
            vplan.contains("VectorTopK"),
            "expected VectorTopK on renamed vector column, got: {vplan}"
        );
        let nearest = h
            .exec(
                &s,
                "SELECT id FROM docs_ren ORDER BY vec <-> '[0.9, 0.0]' LIMIT 1",
            )
            .await;
        assert_eq!(row_values(nearest), vec![vec![I4(2)]]);
        h.exec(&s, "DELETE FROM docs_ren WHERE id = 2").await;
        let nearest_after_del = h
            .exec(
                &s,
                "SELECT id FROM docs_ren ORDER BY vec <-> '[0.9, 0.0]' LIMIT 1",
            )
            .await;
        assert_eq!(row_values(nearest_after_del), vec![vec![I4(1)]]);

        // 4. Rejected renames (collision, missing column, dependent CHECK) leave state unchanged.
        h.exec(
            &s,
            "CREATE TABLE checked_ren (id INT PRIMARY KEY, score INT, \
             CONSTRAINT chk_score CHECK (score >= 0))",
        )
        .await;
        h.exec(&s, "INSERT INTO checked_ren (id, score) VALUES (1, 10)")
            .await;

        for (sql, expected_code, label) in [
            (
                "ALTER TABLE users_ren RENAME COLUMN contact_email TO id",
                RdbErrorCode::DuplicateObject,
                "collision",
            ),
            (
                "ALTER TABLE users_ren RENAME COLUMN nope TO x",
                RdbErrorCode::UndefinedColumn,
                "missing",
            ),
            (
                "ALTER TABLE checked_ren RENAME COLUMN score TO points",
                RdbErrorCode::FeatureNotSupported,
                "dependent-check",
            ),
        ] {
            let e = h.err(&s, sql).await;
            assert_eq!(e.code, expected_code, "{label}: {sql}");
        }
        // Non-referencing CHECK constraint still permits renaming an unrelated column.
        h.exec(&s, "ALTER TABLE checked_ren RENAME COLUMN id TO item_id")
            .await;
        let h = h.reopen();
        let chk_rows = h.exec(&s, "SELECT * FROM checked_ren").await;
        assert_eq!(col_names(&chk_rows), vec!["item_id", "score"]);
        assert_eq!(row_values(chk_rows), vec![vec![I4(1), I4(10)]]);
        h.assert_err_code(
            &s,
            "SELECT points FROM checked_ren",
            RdbErrorCode::UndefinedColumn,
        )
        .await;
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO checked_ren (item_id, score) VALUES (2, -5)"
            )
            .await
            .code,
            RdbErrorCode::CheckViolation
        );
        // Collision left users_ren intact as well.
        let users_cols = h.exec(&s, "SELECT * FROM users_ren").await;
        assert_eq!(col_names(&users_cols), vec!["id", "contact_email", "note"]);
        assert_eq!(users_cols.rows.len(), 2);
    }

    #[tokio::test]
    async fn rename_table_preserves_foreign_key_targets_across_reuse_and_reopen() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // Setup: public.parent (id=1), public.child -> public.parent,
        // self-referencing public.tree (id=1), alt.parent (id=10) + alt.child -> alt.parent,
        // and cross-schema alt.cross_child -> public.parent.
        h.exec_all(&s, &[
            "CREATE TABLE parent (id INT PRIMARY KEY)",
            "INSERT INTO parent (id) VALUES (1)",
            "CREATE TABLE child (id INT PRIMARY KEY, pid INT REFERENCES parent(id))",
            "INSERT INTO child (id, pid) VALUES (1, 1)",
            "CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT REFERENCES tree(id))",
            "INSERT INTO tree (id, parent_id) VALUES (1, NULL)",
            "CREATE SCHEMA alt",
            "CREATE TABLE alt.parent (id INT PRIMARY KEY)",
            "INSERT INTO alt.parent (id) VALUES (10)",
            "CREATE TABLE alt.child (id INT PRIMARY KEY, pid INT REFERENCES alt.parent(id))",
            "CREATE TABLE alt.cross_child (id INT PRIMARY KEY, pid INT REFERENCES public.parent(id))",
            "CREATE TABLE conflict_dst (id INT PRIMARY KEY)",
        ]).await;

        // Rename both public.parent and self-referencing public.tree.
        h.exec(&s, "ALTER TABLE parent RENAME TO renamed").await;
        h.exec(&s, "ALTER TABLE tree RENAME TO tree_v2").await;

        // Immediately after rename: valid key succeeds, missing key fails 23503.
        for (ok_sql, bad_sql) in [
            (
                "INSERT INTO child (id, pid) VALUES (2, 1)",
                "INSERT INTO child (id, pid) VALUES (3, 999)",
            ),
            (
                "INSERT INTO tree_v2 (id, parent_id) VALUES (2, 1)",
                "INSERT INTO tree_v2 (id, parent_id) VALUES (3, 999)",
            ),
            (
                "INSERT INTO alt.child (id, pid) VALUES (1, 10)",
                "INSERT INTO alt.child (id, pid) VALUES (2, 1)",
            ),
            (
                "INSERT INTO alt.cross_child (id, pid) VALUES (1, 1)",
                "INSERT INTO alt.cross_child (id, pid) VALUES (2, 999)",
            ),
        ] {
            h.exec(&s, ok_sql).await;
            h.assert_err_state(&s, bad_sql, RdbErrorCode::ForeignKeyViolation, "23503")
                .await;
        }

        // Recreate old names with disjoint keys only (2 and 50).
        h.exec_all(
            &s,
            &[
                "CREATE TABLE parent (id INT PRIMARY KEY)",
                "INSERT INTO parent (id) VALUES (2)",
                "CREATE TABLE tree (id INT PRIMARY KEY)",
                "INSERT INTO tree (id) VALUES (50)",
            ],
        )
        .await;

        // Both before and after reopen, old names must NOT hijack FK enforcement.
        async fn assert_fk_targets(h: &RdbHarness, s: &RdbSessionContext, base_id: i32) {
            for (ok_sql, bad_sql) in [
                (
                    format!("INSERT INTO child (id, pid) VALUES ({base_id}, 1)"),
                    format!("INSERT INTO child (id, pid) VALUES ({}, 2)", base_id + 1),
                ),
                (
                    format!("INSERT INTO tree_v2 (id, parent_id) VALUES ({base_id}, 1)"),
                    format!(
                        "INSERT INTO tree_v2 (id, parent_id) VALUES ({}, 50)",
                        base_id + 1
                    ),
                ),
                (
                    format!("INSERT INTO alt.cross_child (id, pid) VALUES ({base_id}, 1)"),
                    format!(
                        "INSERT INTO alt.cross_child (id, pid) VALUES ({}, 2)",
                        base_id + 1
                    ),
                ),
                (
                    format!("INSERT INTO alt.child (id, pid) VALUES ({base_id}, 10)"),
                    format!(
                        "INSERT INTO alt.child (id, pid) VALUES ({}, 2)",
                        base_id + 1
                    ),
                ),
            ] {
                h.exec(s, &ok_sql).await;
                h.assert_err_state(s, &bad_sql, RdbErrorCode::ForeignKeyViolation, "23503")
                    .await;
            }
        }
        assert_fk_targets(&h, &s, 10).await;

        // Destination collision leaves both name bindings and constraints intact.
        assert_eq!(
            h.err(&s, "ALTER TABLE renamed RENAME TO conflict_dst")
                .await
                .code,
            RdbErrorCode::DuplicateTable
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM renamed").await.rows[0].values,
            vec![I4(1)]
        );

        // Simulate a failed conditional write (stale cached payload vs underlying row).
        let db_id = h.db_id(&s);
        let expected_ver = h.bump_table_version_raw(db_id, "public", "renamed", 10);
        h.assert_err_state(
            &s,
            "ALTER TABLE renamed RENAME TO renamed_cas",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;

        // Reopen and verify persistence of renamed FK targets and intact CAS failure state.
        let h = h.reopen();
        assert_fk_targets(&h, &s, 20).await;
        h.assert_err_code(
            &s,
            "SELECT id FROM renamed_cas",
            RdbErrorCode::UndefinedTable,
        )
        .await;
        let persisted = h.table(db_id, "public", "renamed");
        assert_eq!(persisted.schema_version, expected_ver);
        assert_eq!(
            h.exec(&s, "SELECT id FROM conflict_dst").await.rows.len(),
            0
        );

        // Qualified CHECK constraints follow table rename across old-name reuse and reopen,
        // without rewriting literals/unqualified checks or mutating state on failed rename.
        let hc = RdbHarness::new();
        hc.exec_all(
            &s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, v INT, note TEXT)",
                "ALTER TABLE t ADD CONSTRAINT positive CHECK (t.v >= 0)",
                "ALTER TABLE t ADD CONSTRAINT lit_safe CHECK (t.note != 't.v' AND v < 100)",
                "ALTER TABLE t ADD CONSTRAINT unqual CHECK (v < 1000)",
                "INSERT INTO t (id, v, note) VALUES (1, 5, 'ok')",
            ],
        )
        .await;
        let hc_db_id = hc
            .engine
            .catalog()
            .get_database(&s.cluster, &s.database)
            .unwrap()
            .unwrap()
            .db_id;
        let unqual_before = hc
            .table(hc_db_id, "public", "t")
            .constraints
            .into_iter()
            .find(
                |c| matches!(c, rdb::catalog::TableConstraint::Check { name, .. } if name == "unqual"),
            )
            .unwrap();
        hc.exec_all(
            &s,
            &[
                "ALTER TABLE t RENAME TO renamed",
                "INSERT INTO renamed (id, v, note) VALUES (2, 10, 'renamed.v')",
                "CREATE TABLE t (id INT PRIMARY KEY, v INT)",
                "INSERT INTO t (id, v) VALUES (1, -5)",
                "CREATE TABLE chk_conflict (id INT PRIMARY KEY)",
            ],
        )
        .await;
        hc.assert_err_state(
            &s,
            "INSERT INTO renamed (id, v, note) VALUES (3, -1, 'ok')",
            RdbErrorCode::CheckViolation,
            "23514",
        )
        .await;
        let chk_before = hc.table(hc_db_id, "public", "renamed");
        assert_eq!(
            chk_before
                .constraints
                .iter()
                .find(|c| matches!(c, rdb::catalog::TableConstraint::Check { name, .. } if name == "unqual"))
                .unwrap(),
            &unqual_before
        );
        assert_eq!(
            hc.err(&s, "ALTER TABLE renamed RENAME TO chk_conflict")
                .await
                .code,
            RdbErrorCode::DuplicateTable
        );
        let chk_after = hc.table(chk_before.db_id, "public", "renamed");
        assert_eq!(chk_after.constraints, chk_before.constraints);
        assert_eq!(chk_after.schema_version, chk_before.schema_version);
        assert_eq!(
            hc.exec(&s, "SELECT id, v, note FROM renamed ORDER BY id")
                .await
                .rows
                .len(),
            2
        );

        let hc = hc.reopen();
        hc.exec(
            &s,
            "INSERT INTO renamed (id, v, note) VALUES (4, 20, 'renamed.v')",
        )
        .await;
        hc.exec(&s, "UPDATE renamed SET v = 25 WHERE id = 4").await;
        for bad_sql in [
            "INSERT INTO renamed (id, v, note) VALUES (5, -2, 'ok')",
            "UPDATE renamed SET v = -3 WHERE id = 4",
            "INSERT INTO renamed (id, v, note) VALUES (6, 100, 'ok')",
            "INSERT INTO renamed (id, v, note) VALUES (7, 1, 't.v')",
        ] {
            hc.assert_err_state(&s, bad_sql, RdbErrorCode::CheckViolation, "23514")
                .await;
        }
        assert_eq!(
            hc.exec(&s, "SELECT v FROM renamed WHERE id = 4").await.rows[0].values,
            vec![I4(25)]
        );

        // Secondary and UNIQUE backing index owner names follow table rename atomically
        // across old-name reuse, rejected rename, index CAS conflict, and reopen.
        let hi = RdbHarness::new();
        hi.exec_all(
            &s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, v INT, u INT UNIQUE)",
                "CREATE INDEX idx_t_v ON t (v)",
                "INSERT INTO t (id, v, u) VALUES (1, 10, 100)",
                "CREATE TABLE ix_conflict (id INT PRIMARY KEY)",
            ],
        )
        .await;
        let hi_db_id = hi
            .engine
            .catalog()
            .get_database(&s.cluster, &s.database)
            .unwrap()
            .unwrap()
            .db_id;
        let orig_oid = hi.table(hi_db_id, "public", "t").table_oid;
        let mut orig_indexes = hi
            .engine
            .catalog()
            .list_indexes_for_table(hi_db_id, orig_oid)
            .unwrap();
        orig_indexes.sort_by_key(|ix| ix.index_oid);
        assert_eq!(orig_indexes.len(), 2);
        assert!(
            orig_indexes
                .iter()
                .any(|ix| ix.name == "idx_t_v" && !ix.unique)
        );
        assert!(orig_indexes.iter().any(|ix| ix.unique));

        let assert_index_owners =
            |h: &RdbHarness, expected_table: &str, expected_orig: &[rdb::catalog::IndexMeta]| {
                let mut live = h
                    .engine
                    .catalog()
                    .list_indexes_for_table(hi_db_id, orig_oid)
                    .unwrap();
                live.sort_by_key(|ix| ix.index_oid);
                assert_eq!(live.len(), expected_orig.len());
                for (actual, before) in live.iter().zip(expected_orig.iter()) {
                    assert_eq!(actual.table_name, expected_table, "index {}", actual.name);
                    assert_eq!(actual.table_oid, orig_oid);
                    assert_eq!(actual.index_oid, before.index_oid);
                    assert_eq!(actual.schema_name, before.schema_name);
                    assert_eq!(actual.name, before.name);
                    assert_eq!(actual.unique, before.unique);
                    assert_eq!(actual.method, before.method);
                    assert_eq!(actual.columns, before.columns);
                    assert_eq!(actual.vector_op_class, before.vector_op_class);
                    assert_eq!(actual.created_at_ms, before.created_at_ms);
                }
            };

        hi.exec(&s, "ALTER TABLE t RENAME TO renamed").await;
        assert_index_owners(&hi, "renamed", &orig_indexes);

        let plan = hi.explain(&s, "SELECT id FROM renamed WHERE v = 10").await;
        assert!(
            plan.contains("BTreeIndex"),
            "expected index lookup on renamed table, got: {plan}"
        );
        assert_eq!(
            hi.exec(&s, "SELECT id FROM renamed WHERE v = 10")
                .await
                .rows[0]
                .values,
            vec![I4(1)]
        );
        hi.assert_err_state(
            &s,
            "INSERT INTO renamed (id, v, u) VALUES (2, 20, 100)",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;

        // Reusing old name `t` must not alias or alter the renamed table's index metadata.
        hi.exec_all(
            &s,
            &[
                "CREATE TABLE t (id INT PRIMARY KEY, v INT, u INT UNIQUE)",
                "CREATE INDEX idx_t2_v ON t (v)",
                "INSERT INTO t (id, v, u) VALUES (9, 99, 100)",
            ],
        )
        .await;
        let reused_oid = hi.table(hi_db_id, "public", "t").table_oid;
        assert_ne!(reused_oid, orig_oid);
        assert_index_owners(&hi, "renamed", &orig_indexes);
        let reused_indexes = hi
            .engine
            .catalog()
            .list_indexes_for_table(hi_db_id, reused_oid)
            .unwrap();
        assert_eq!(reused_indexes.len(), 2);
        assert!(reused_indexes.iter().all(|ix| ix.table_name == "t"));
        assert_eq!(
            hi.exec(&s, "SELECT id FROM t WHERE v = 99").await.rows[0].values,
            vec![I4(9)]
        );

        // Rejected rename leaves index owner names unchanged.
        assert_eq!(
            hi.err(&s, "ALTER TABLE renamed RENAME TO ix_conflict")
                .await
                .code,
            RdbErrorCode::DuplicateTable
        );
        assert_index_owners(&hi, "renamed", &orig_indexes);

        // Simulate a catalog write conflict on an attached index row: neither the table
        // nor the sibling UNIQUE backing index may be partially renamed.
        let expected_ts = hi.bump_index_ts_raw(hi_db_id, "public", "idx_t_v", 10, Some("renamed"));
        hi.assert_err_state(
            &s,
            "ALTER TABLE renamed RENAME TO renamed_ix_cas",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;

        // Reopen and verify all persisted index owner names, OIDs, lookups, uniqueness,
        // and that the failed index CAS left zero partial state.
        let hi = hi.reopen();
        hi.assert_err_code(
            &s,
            "SELECT id FROM renamed_ix_cas",
            RdbErrorCode::UndefinedTable,
        )
        .await;
        let mut expected_after_reopen = orig_indexes.clone();
        expected_after_reopen
            .iter_mut()
            .find(|ix| ix.name == "idx_t_v")
            .unwrap()
            .created_at_ms = expected_ts;
        assert_index_owners(&hi, "renamed", &expected_after_reopen);
        let reused_after_reopen = hi
            .engine
            .catalog()
            .list_indexes_for_table(hi_db_id, reused_oid)
            .unwrap();
        assert_eq!(reused_after_reopen.len(), 2);
        assert!(reused_after_reopen.iter().all(|ix| ix.table_name == "t"));
        assert_eq!(
            hi.exec(&s, "SELECT id FROM renamed WHERE v = 10")
                .await
                .rows[0]
                .values,
            vec![I4(1)]
        );
        hi.assert_err_state(
            &s,
            "INSERT INTO renamed (id, v, u) VALUES (3, 30, 100)",
            RdbErrorCode::UniqueViolation,
            "23505",
        )
        .await;
    }

    #[tokio::test]
    async fn add_column_enforces_defaults_nullability_and_cas_reopen() {
        use rdb::catalog::codec::{CatalogRecord, decode_catalog_record, encode_catalog_record};
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        // 1. Populated table with explicit NULL, online nullable ADD COLUMN, and NOT NULL DEFAULT 7.
        h.exec(
            &s,
            "CREATE TABLE items (id INT PRIMARY KEY, a INT, note TEXT)",
        )
        .await;
        let big = "x".repeat(5000);
        h.exec_p(
            &s,
            "INSERT INTO items (id, a, note) VALUES (1, NULL, $1)",
            &[t(&big)],
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO items (id, a, note) VALUES (2, 10, 'second')",
        )
        .await;
        h.exec(&s, "CREATE INDEX idx_items_a ON items (a)").await;

        let db_id = h.db_id(&s);
        let items_oid = h.table(db_id, "public", "items").table_oid;
        let raw_before_ddl = h.raw_rows(db_id, items_oid);
        assert_eq!(raw_before_ddl.len(), 2);
        let row1_key = raw_before_ddl[0].0.clone();
        let row1_bytes_before = raw_before_ddl[0].1.clone();
        let seq_before = h.engine.current_commit_seq();

        // Online addition of nullable no-default column leaves existing rows NULL and rewrites zero rows.
        h.exec(&s, "ALTER TABLE items ADD COLUMN opt TEXT").await;
        assert_eq!(h.raw_rows(db_id, items_oid), raw_before_ddl);
        assert_eq!(h.engine.current_commit_seq(), seq_before);

        // IF NOT EXISTS on an existing column is a no-op.
        h.exec(
            &s,
            "ALTER TABLE items ADD COLUMN IF NOT EXISTS opt INT NOT NULL DEFAULT 99",
        )
        .await;
        h.assert_err_code(
            &s,
            "ALTER TABLE items ADD COLUMN opt INT",
            RdbErrorCode::DuplicateObject,
        )
        .await;

        // Add NOT NULL DEFAULT 7: catalog-only atomic publish (ZERO KV row writes).
        h.exec(
            &s,
            "ALTER TABLE items ADD COLUMN n INT NOT NULL DEFAULT 7 CHECK (n > 0)",
        )
        .await;
        assert_eq!(h.raw_rows(db_id, items_oid), raw_before_ddl);
        assert_eq!(h.engine.current_commit_seq(), seq_before);

        h.exec(
            &s,
            "INSERT INTO items (id, a, note) VALUES (3, 20, 'third')",
        )
        .await;
        h.exec(
            &s,
            "INSERT INTO items (id, a, note, opt, n) VALUES (4, 30, 'fourth', 'set', 42)",
        )
        .await;

        // Nullable column with non-null default: no rewrite, explicit NULLs stay NULL.
        h.exec(&s, "ALTER TABLE items ADD COLUMN m INT DEFAULT 5")
            .await;
        h.exec(
            &s,
            "INSERT INTO items (id, a, note, n, m) VALUES (5, 40, 'fifth', 8, NULL)",
        )
        .await;
        h.exec(&s, "UPDATE items SET m = NULL WHERE id = 2").await;
        // Second ADD COLUMN must preserve explicit NULLs in physically present columns `m` and `a`.
        h.exec(
            &s,
            "ALTER TABLE items ADD COLUMN tag TEXT DEFAULT upper('ok')",
        )
        .await;
        // Row 1 was never updated, so its stored KV bytes MUST remain byte-for-byte identical.
        let row1_after = h
            .raw_rows(db_id, items_oid)
            .into_iter()
            .find(|(k, _)| *k == row1_key)
            .unwrap()
            .1;
        assert_eq!(
            row1_after, row1_bytes_before,
            "catalog-only ADD COLUMN must not rewrite pre-existing row bytes"
        );
        // CHECK constraint added with the column must reject future invalid inserts.
        assert_eq!(
            h.err(
                &s,
                "INSERT INTO items (id, a, note, n) VALUES (99, 1, 'bad', -1)",
            )
            .await
            .code,
            RdbErrorCode::CheckViolation
        );

        // DML conflict preimage path sees `n = 7` on physically narrow old row 1.
        h.exec(
            &s,
            "INSERT INTO items (id, a, note) VALUES (1, 1, 'ignored') ON CONFLICT (id) DO NOTHING",
        )
        .await;
        assert_eq!(
            h.exec(
                &s,
                "INSERT INTO items (id, a, note) VALUES (1, NULL, 'x') ON CONFLICT (id) DO UPDATE SET opt = 'seen' RETURNING n",
            )
            .await
            .rows[0]
                .values,
            vec![I4(7)]
        );
        // Restore row 1's `opt` to NULL for the shared assertion (now physically wider on id = 1).
        h.exec(&s, "UPDATE items SET opt = NULL WHERE id = 1").await;
        // Verify a brand-new row inserted before ADD COLUMN `tag` still stays byte-for-byte unchanged.
        h.exec(
            &s,
            "INSERT INTO items (id, a, note) VALUES (6, 50, 'sixth')",
        )
        .await;
        let row6_key = RdbHarness::pk_key(db_id, items_oid, &[I4(6)]);
        let row6_bytes_before = h
            .raw_rows(db_id, items_oid)
            .into_iter()
            .find(|(k, _)| *k == row6_key)
            .unwrap()
            .1;
        h.exec(&s, "ALTER TABLE items ADD COLUMN extra INT DEFAULT 11")
            .await;
        let row6_after = h
            .raw_rows(db_id, items_oid)
            .into_iter()
            .find(|(k, _)| *k == row6_key)
            .unwrap()
            .1;
        assert_eq!(row6_after, row6_bytes_before);

        // CREATE INDEX on an added column backfills from once-evaluated defaults.
        h.exec(&s, "CREATE INDEX idx_items_n ON items (n)").await;

        async fn assert_items(h: &RdbHarness, s: &RdbSessionContext, big: &str) {
            let r = h
                .exec(
                    s,
                    "SELECT id, a, note, opt, n, m, tag, extra FROM items ORDER BY id",
                )
                .await;
            assert_eq!(
                row_values(r),
                vec![
                    vec![I4(1), Null, t(big), Null, I4(7), I4(5), t("OK"), I4(11)],
                    vec![
                        I4(2),
                        I4(10),
                        t("second"),
                        Null,
                        I4(7),
                        Null,
                        t("OK"),
                        I4(11)
                    ],
                    vec![
                        I4(3),
                        I4(20),
                        t("third"),
                        Null,
                        I4(7),
                        I4(5),
                        t("OK"),
                        I4(11)
                    ],
                    vec![
                        I4(4),
                        I4(30),
                        t("fourth"),
                        t("set"),
                        I4(42),
                        I4(5),
                        t("OK"),
                        I4(11),
                    ],
                    vec![
                        I4(5),
                        I4(40),
                        t("fifth"),
                        Null,
                        I4(8),
                        Null,
                        t("OK"),
                        I4(11)
                    ],
                    vec![
                        I4(6),
                        I4(50),
                        t("sixth"),
                        Null,
                        I4(7),
                        I4(5),
                        t("OK"),
                        I4(11)
                    ],
                ]
            );
            // PK point lookup sees the missing default.
            let pk_row = h.exec(s, "SELECT id, extra FROM items WHERE id = 6").await;
            assert_eq!(pk_row.rows[0].values, vec![I4(6), I4(11)]);
            // Index scan on newly added column `n` finds old and new defaulted rows.
            let filtered = h
                .exec(s, "SELECT id FROM items WHERE n = 7 ORDER BY id")
                .await;
            assert_eq!(
                row_values(filtered),
                vec![vec![I4(1)], vec![I4(2)], vec![I4(3)], vec![I4(6)]]
            );
            // Existing secondary index lookup returns missing defaults too.
            let by_idx = h
                .exec(s, "SELECT id, n, extra FROM items WHERE a = 10")
                .await;
            assert_eq!(by_idx.rows[0].values, vec![I4(2), I4(7), I4(11)]);
        }
        assert_items(&h, &s, &big).await;

        // 2. Reject invalid/unsupported combinations before any mutation to schema or raw bytes.
        let raw_before_rejections = h.raw_rows(db_id, items_oid);
        for (bad_sql, expected_code) in [
            (
                "ALTER TABLE items ADD COLUMN nn_missing INT NOT NULL",
                RdbErrorCode::NotNullViolation,
            ),
            (
                "ALTER TABLE items ADD COLUMN nn_null INT NOT NULL DEFAULT NULL",
                RdbErrorCode::NotNullViolation,
            ),
            (
                "ALTER TABLE items ADD COLUMN ts TIMESTAMPTZ DEFAULT now()",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE items ADD COLUMN who TEXT DEFAULT current_user",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE items ADD COLUMN msg TEXT DEFAULT aws_sqs.send_message('q', 'body')",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE items ADD COLUMN p INT DEFAULT $1",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE items ADD COLUMN bad_cast INT DEFAULT 'nope'",
                RdbErrorCode::InvalidTextRepresentation,
            ),
            (
                "ALTER TABLE items ADD COLUMN ser SERIAL",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE items ADD COLUMN bad_chk INT DEFAULT 7 CHECK (bad_chk > 10)",
                RdbErrorCode::CheckViolation,
            ),
            (
                "ALTER TABLE items ADD COLUMN cross_chk INT DEFAULT 7 CHECK (cross_chk > a)",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE items ADD COLUMN dup_u INT NOT NULL DEFAULT 7 UNIQUE",
                RdbErrorCode::FeatureNotSupported,
            ),
        ] {
            let e = h.err(&s, bad_sql).await;
            assert_eq!(e.code, expected_code, "{bad_sql}");
            if expected_code == RdbErrorCode::NotNullViolation {
                assert_eq!(e.sqlstate(), "23502", "{bad_sql}");
            }
        }
        for tail in [
            "NOT NULL NULL",
            "NULL NOT NULL",
            "DEFAULT 1 NOT NULL DEFAULT 2",
            "DEFAULT 1 DEFAULT 2",
        ] {
            let sql = format!("ALTER TABLE items ADD COLUMN x INT {tail}");
            assert_eq!(h.err(&s, &sql).await.sqlstate(), "42601", "{tail}");
        }
        // Foreign key default must reference an existing parent key.
        h.exec(&s, "CREATE TABLE fk_parent (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO fk_parent (id) VALUES (1)").await;
        assert_eq!(
            h.err(
                &s,
                "ALTER TABLE items ADD COLUMN pid INT DEFAULT 999 REFERENCES fk_parent(id)",
            )
            .await
            .code,
            RdbErrorCode::ForeignKeyViolation
        );
        assert_eq!(
            col_names(&h.exec(&s, "SELECT * FROM items ORDER BY id").await),
            vec!["id", "a", "note", "opt", "n", "m", "tag", "extra"]
        );
        assert_eq!(h.raw_rows(db_id, items_oid), raw_before_rejections);
        assert_items(&h, &s, &big).await;

        // 3. Existing dynamic defaults remain dynamic (never turned into constants).
        h.exec(
            &s,
            "CREATE TABLE dyn_t (id INT PRIMARY KEY, ts TIMESTAMPTZ DEFAULT now())",
        )
        .await;
        h.exec(&s, "INSERT INTO dyn_t (id) VALUES (1)").await;
        assert!(!matches!(
            h.exec(&s, "SELECT ts FROM dyn_t WHERE id = 1").await.rows[0].values[0],
            RdbValue::Null
        ));

        // 4. Empty-table controls (including atomic ADD COLUMN ... UNIQUE on an empty table).
        h.exec(&s, "CREATE TABLE empty_t (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "ALTER TABLE empty_t ADD COLUMN nn INT NOT NULL")
            .await;
        h.assert_err_code(
            &s,
            "INSERT INTO empty_t (id) VALUES (1)",
            RdbErrorCode::NotNullViolation,
        )
        .await;
        h.exec(&s, "INSERT INTO empty_t (id, nn) VALUES (1, 5)")
            .await;
        assert_eq!(
            h.exec(&s, "SELECT id, nn FROM empty_t").await.rows[0].values,
            vec![I4(1), I4(5)]
        );
        h.exec_all(
            &s,
            &[
                "ALTER TABLE empty_t ADD COLUMN dn INT DEFAULT NULL",
                "ALTER TABLE empty_t ADD COLUMN dn2 INT DEFAULT 3 NOT NULL",
                "INSERT INTO empty_t (id, nn) VALUES (2, 6)",
            ],
        )
        .await;
        assert_eq!(
            h.exec(&s, "SELECT dn, dn2 FROM empty_t WHERE id = 2")
                .await
                .rows[0]
                .values,
            vec![Null, I4(3)]
        );
        assert_eq!(
            h.err(&s, "INSERT INTO empty_t (id, nn, dn2) VALUES (3, 7, NULL)")
                .await
                .sqlstate(),
            "23502"
        );
        h.exec(&s, "CREATE TABLE empty_t2 (id INT PRIMARY KEY)")
            .await;
        assert_eq!(
            h.err(
                &s,
                "ALTER TABLE empty_t2 ADD COLUMN ts TIMESTAMPTZ DEFAULT now()",
            )
            .await
            .code,
            RdbErrorCode::FeatureNotSupported
        );
        h.exec(
            &s,
            "ALTER TABLE empty_t2 ADD COLUMN n INT NOT NULL DEFAULT 7 UNIQUE",
        )
        .await;
        h.exec(&s, "INSERT INTO empty_t2 (id) VALUES (1)").await;
        assert_eq!(
            h.exec(&s, "SELECT id, n FROM empty_t2").await.rows[0].values,
            vec![I4(1), I4(7)]
        );
        assert_eq!(
            h.err(&s, "INSERT INTO empty_t2 (id, n) VALUES (2, 7)")
                .await
                .code,
            RdbErrorCode::UniqueViolation
        );

        // 6. Existing GJRDC1 catalog bytes + CAS compatibility + pre/post publication crash/reopen proof.
        h.exec(&s, "CREATE TABLE cas_t (id INT PRIMARY KEY, body TEXT)")
            .await;
        let cas_big = "z".repeat(4500);
        h.exec_p(
            &s,
            "INSERT INTO cas_t (id, body) VALUES (1, $1)",
            &[t(&cas_big)],
        )
        .await;
        let cas_meta = h.table(db_id, "public", "cas_t");
        let cas_raw_before = h.raw_rows(db_id, cas_meta.table_oid);
        // Round-trip existing catalog record bytes unchanged.
        let encoded_cas = encode_catalog_record(&CatalogRecord::Table(cas_meta.clone())).unwrap();
        assert_eq!(
            decode_catalog_record(&encoded_cas).unwrap(),
            CatalogRecord::Table(cas_meta.clone())
        );
        // Pre-publication failure (stale CAS): simulates abort before catalog commit.
        let expected_ver = h.bump_table_version_raw(db_id, "public", "cas_t", 10);
        h.assert_err_state(
            &s,
            "ALTER TABLE cas_t ADD COLUMN n INT NOT NULL DEFAULT 7",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        assert_eq!(h.raw_rows(db_id, cas_meta.table_oid), cas_raw_before);
        let before_reopen = h.exec(&s, "SELECT * FROM cas_t").await;
        assert_eq!(col_names(&before_reopen), vec!["id", "body"]);
        assert_eq!(before_reopen.rows[0].values, vec![I4(1), t(&cas_big)]);

        // Reopen after pre-publication failure: original schema and bytes intact.
        let h = h.reopen();
        assert_items(&h, &s, &big).await;
        assert_eq!(
            h.err(&s, "INSERT INTO empty_t2 (id, n) VALUES (2, 7)")
                .await
                .code,
            RdbErrorCode::UniqueViolation
        );
        let persisted = h.table(db_id, "public", "cas_t");
        assert_eq!(persisted.schema_version, expected_ver);
        assert!(persisted.column_index("n").is_none());
        assert_eq!(h.raw_rows(db_id, cas_meta.table_oid), cas_raw_before);

        // Publish catalog-only ADD COLUMN and immediately reopen (post-publication crash boundary).
        h.exec(&s, "ALTER TABLE cas_t ADD COLUMN n INT NOT NULL DEFAULT 7")
            .await;
        assert_eq!(
            h.raw_rows(db_id, cas_meta.table_oid),
            cas_raw_before,
            "post-publication raw row bytes must be unchanged"
        );
        let h = h.reopen();
        assert_eq!(
            h.raw_rows(db_id, cas_meta.table_oid),
            cas_raw_before,
            "post-reopen raw row bytes must remain unchanged"
        );
        assert_eq!(
            h.exec(&s, "SELECT id, body, n FROM cas_t").await.rows[0].values,
            vec![I4(1), t(&cas_big), I4(7)]
        );
        h.exec(&s, "INSERT INTO cas_t (id, body) VALUES (2, 'new')")
            .await;
        assert_eq!(
            h.rows(&s, "SELECT id, n FROM cas_t ORDER BY id").await,
            vec![vec![I4(1), I4(7)], vec![I4(2), I4(7)]]
        );
    }

    #[tokio::test]
    async fn add_column_fences_races_and_binds_inline_fks() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        let db_id = h.db_id(&s);
        // 5. Concurrent write racing empty-table NOT NULL check (both active-tx and stale-version fence).
        h.exec(&s, "CREATE TABLE race_a (id INT PRIMARY KEY)").await;
        let tx_a = h
            .engine
            .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
            .await
            .unwrap()
            .tx_id;
        let mut s_a = s.clone();
        s_a.tx_id = Some(tx_a);
        h.exec(&s_a, "INSERT INTO race_a (id) VALUES (1)").await;
        h.assert_err_state(
            &s,
            "ALTER TABLE race_a ADD COLUMN nn INT NOT NULL",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        assert!(
            h.table(db_id, "public", "race_a")
                .column_index("nn")
                .is_none()
        );
        h.engine.commit_tx(&s, tx_a).await.unwrap();
        assert_eq!(
            h.exec(&s, "SELECT id FROM race_a").await.rows[0].values,
            vec![I4(1)]
        );

        // Stale-schema-version write staged after empty-table check is fenced at commit.
        h.exec(&s, "CREATE TABLE race_b (id INT PRIMARY KEY)").await;
        let race_b_meta = h.table(db_id, "public", "race_b");
        let old_ver = race_b_meta.schema_version;
        let tx_b = h
            .engine
            .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
            .await
            .unwrap()
            .tx_id;
        h.exec(&s, "ALTER TABLE race_b ADD COLUMN nn INT NOT NULL")
            .await;
        let stale_key = RdbHarness::pk_key(db_id, race_b_meta.table_oid, &[I4(1)]);
        h.assert_stale_stage_rejected(
            &s,
            tx_b,
            stale_key,
            old_ver,
            &[contracts::rdb::RdbColumnType::Int4],
            &[I4(1)],
        )
        .await;
        assert!(
            h.exec(&s, "SELECT * FROM race_b").await.rows.is_empty(),
            "stale v1 row must never commit under v2 NOT NULL schema"
        );

        h.exec_all(
            &s,
            &[
                "CREATE TABLE fk_parent (id INT PRIMARY KEY)",
                "INSERT INTO fk_parent (id) VALUES (1)",
            ],
        )
        .await;
        // Inline ADD COLUMN REFERENCES must bind against the candidate schema even for NULL defaults
        // and empty tables, matching CREATE TABLE diagnostics without publishing partial metadata.
        h.exec(&s, "CREATE TABLE empty_fk_child (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "CREATE TABLE pop_fk_child (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO pop_fk_child (id) VALUES (1)").await;
        let empty_fk_before = h.table(db_id, "public", "empty_fk_child");
        let pop_fk_before = h.table(db_id, "public", "pop_fk_child");
        let pop_fk_raw_before = h.raw_rows(db_id, pop_fk_before.table_oid);

        let create_missing_tbl_err = h
            .err(
                &s,
                "CREATE TABLE probe_missing_tbl (id INT PRIMARY KEY, pid INT REFERENCES public.missing_parent(id))",
            )
            .await;
        assert_eq!(
            (
                create_missing_tbl_err.code,
                create_missing_tbl_err.sqlstate()
            ),
            (RdbErrorCode::UndefinedTable, "42P01")
        );
        let create_missing_col_err = h
            .err(
                &s,
                "CREATE TABLE probe_missing_col (id INT PRIMARY KEY, pid INT REFERENCES public.fk_parent(missing_col))",
            )
            .await;
        assert_eq!(
            (
                create_missing_col_err.code,
                create_missing_col_err.sqlstate()
            ),
            (RdbErrorCode::UndefinedColumn, "42703")
        );
        for (bad_sql, expected) in [
            (
                "ALTER TABLE empty_fk_child ADD COLUMN pid INT REFERENCES public.missing_parent(id)",
                (
                    create_missing_tbl_err.code,
                    create_missing_tbl_err.sqlstate(),
                ),
            ),
            (
                "ALTER TABLE pop_fk_child ADD COLUMN pid INT REFERENCES public.missing_parent(id)",
                (
                    create_missing_tbl_err.code,
                    create_missing_tbl_err.sqlstate(),
                ),
            ),
            (
                "ALTER TABLE empty_fk_child ADD COLUMN pid INT UNIQUE REFERENCES public.missing_parent(id)",
                (
                    create_missing_tbl_err.code,
                    create_missing_tbl_err.sqlstate(),
                ),
            ),
            (
                "ALTER TABLE pop_fk_child ADD COLUMN pid INT DEFAULT 1 REFERENCES public.missing_parent(id)",
                (
                    create_missing_tbl_err.code,
                    create_missing_tbl_err.sqlstate(),
                ),
            ),
            (
                "ALTER TABLE empty_fk_child ADD COLUMN pid INT REFERENCES public.fk_parent(missing_col)",
                (
                    create_missing_col_err.code,
                    create_missing_col_err.sqlstate(),
                ),
            ),
            (
                "ALTER TABLE pop_fk_child ADD COLUMN pid INT REFERENCES public.fk_parent(missing_col)",
                (
                    create_missing_col_err.code,
                    create_missing_col_err.sqlstate(),
                ),
            ),
            (
                "ALTER TABLE pop_fk_child ADD COLUMN pid INT DEFAULT 1 REFERENCES public.fk_parent(missing_col)",
                (
                    create_missing_col_err.code,
                    create_missing_col_err.sqlstate(),
                ),
            ),
        ] {
            let e = h.err(&s, bad_sql).await;
            assert_eq!((e.code, e.sqlstate()), expected, "{bad_sql}");
        }
        let h = h.reopen();
        for (tname, before) in [
            ("empty_fk_child", &empty_fk_before),
            ("pop_fk_child", &pop_fk_before),
        ] {
            let after = h.table(db_id, "public", tname);
            assert_eq!(after.columns.len(), 1, "{tname}");
            assert_eq!(after.constraints, before.constraints, "{tname}");
            assert_eq!(after.schema_version, before.schema_version, "{tname}");
            assert!(
                h.engine
                    .catalog()
                    .list_indexes_for_table(db_id, after.table_oid)
                    .unwrap()
                    .is_empty(),
                "{tname} must have no stray index"
            );
        }

        // Valid nullable FK with existing rows, non-NULL missing-parent rejection, IF NOT EXISTS,
        // and valid self-reference (including referencing the newly added column).
        h.exec(
            &s,
            "ALTER TABLE pop_fk_child ADD COLUMN pid INT REFERENCES public.fk_parent(id)",
        )
        .await;
        assert_eq!(
            h.raw_rows(db_id, pop_fk_before.table_oid),
            pop_fk_raw_before
        );
        assert_eq!(
            h.exec(&s, "SELECT id, pid FROM pop_fk_child").await.rows[0].values,
            vec![I4(1), RdbValue::Null]
        );
        h.exec(
            &s,
            "ALTER TABLE pop_fk_child ADD COLUMN IF NOT EXISTS pid INT REFERENCES public.missing_parent(id)",
        )
        .await;
        let missing_parent_val_err = h
            .err(
                &s,
                "ALTER TABLE pop_fk_child ADD COLUMN pid2 INT DEFAULT 999 REFERENCES public.fk_parent(id)",
            )
            .await;
        assert_eq!(
            (
                missing_parent_val_err.code,
                missing_parent_val_err.sqlstate()
            ),
            (RdbErrorCode::ForeignKeyViolation, "23503")
        );
        h.exec(&s, "CREATE TABLE fk_self (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO fk_self (id) VALUES (1)").await;
        let bad_self_err = h
            .err(
                &s,
                "ALTER TABLE fk_self ADD COLUMN parent_id INT REFERENCES public.fk_self(missing_col)",
            )
            .await;
        assert_eq!(
            (bad_self_err.code, bad_self_err.sqlstate()),
            (
                create_missing_col_err.code,
                create_missing_col_err.sqlstate()
            )
        );
        h.exec(
            &s,
            "ALTER TABLE fk_self ADD COLUMN parent_id INT REFERENCES public.fk_self(id)",
        )
        .await;
        h.exec(
            &s,
            "ALTER TABLE fk_self ADD COLUMN peer_id INT REFERENCES public.fk_self(peer_id)",
        )
        .await;
        h.assert_err_state(
            &s,
            "ALTER TABLE fk_self ADD COLUMN def_bad INT DEFAULT 999 REFERENCES public.fk_self(id)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.exec(
            &s,
            "ALTER TABLE fk_self ADD COLUMN def_ok INT DEFAULT 1 REFERENCES public.fk_self(id)",
        )
        .await;
        let h = h.reopen();
        let pop_fk_after = h.table(db_id, "public", "pop_fk_child");
        assert!(pop_fk_after.column_index("pid2").is_none());
        assert_eq!(
            h.exec(&s, "SELECT id, pid FROM pop_fk_child ORDER BY id")
                .await
                .rows[0]
                .values,
            vec![I4(1), RdbValue::Null]
        );
        h.assert_err_state(
            &s,
            "INSERT INTO pop_fk_child (id, pid) VALUES (2, 999)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.exec(&s, "INSERT INTO pop_fk_child (id, pid) VALUES (2, NULL)")
            .await;
        h.exec(&s, "INSERT INTO pop_fk_child (id, pid) VALUES (3, 1)")
            .await;
        h.assert_err_state(
            &s,
            "INSERT INTO fk_self (id, parent_id) VALUES (2, 999)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.exec(&s, "INSERT INTO fk_self (id, parent_id) VALUES (2, 1)")
            .await;
        h.assert_err_state(
            &s,
            "DELETE FROM fk_self WHERE id = 1",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
    }

    #[tokio::test]
    async fn inbound_foreign_keys_enforced_on_delete_update_and_concurrency() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        // Base schema: parent with secondary index + unique column, child referencing PK and unique.
        h.exec_all(&s, &[
            "CREATE TABLE p (id INT PRIMARY KEY, label TEXT NOT NULL, ucode TEXT UNIQUE)",
            "CREATE INDEX idx_p_label ON p (label)",
            "CREATE TABLE c (id INT PRIMARY KEY, pid INT REFERENCES p(id), uref TEXT REFERENCES p(ucode))",
            "CREATE INDEX idx_c_pid ON c (pid)",
            "INSERT INTO p (id, label, ucode) VALUES (1, 'one', 'u1'), (2, 'two', 'u2'), (3, 'three', 'u3')",
            "INSERT INTO c (id, pid, uref) VALUES (10, 1, 'u1'), (11, NULL, NULL), (12, 3, NULL)",
            // Composite key target (renamed below).
            "CREATE TABLE cp_orig (a INT, b INT, val TEXT, PRIMARY KEY (a, b))",
            "INSERT INTO cp_orig (a, b, val) VALUES (1, 10, 'x'), (1, 20, 'y')",
            "CREATE TABLE cc (id INT PRIMARY KEY, pa INT, pb INT, FOREIGN KEY (pa, pb) REFERENCES cp_orig (a, b))",
            "INSERT INTO cc (id, pa, pb) VALUES (1, 1, 10)",
            // Self-referencing tree.
            "CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT REFERENCES tree(id))",
            "INSERT INTO tree (id, parent_id) VALUES (1, NULL), (2, 1), (3, NULL)",
            "UPDATE tree SET parent_id = 3 WHERE id = 3",
            // PK-only table for concurrent non-key UPDATE compatibility check.
            "CREATE TABLE pk_p (id INT PRIMARY KEY, name TEXT NOT NULL)",
            "CREATE TABLE pk_c (id INT PRIMARY KEY, pid INT REFERENCES pk_p(id))",
            "INSERT INTO pk_p (id, name) VALUES (1, 'init')",
        ]).await;

        // Control: inserting a child referencing a missing key fails 23503.
        h.assert_err_state(
            &s,
            "INSERT INTO c (id, pid, uref) VALUES (99, 999, NULL)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;

        // Rename composite parent table and key column; inbound FK enforcement must follow the rename.
        h.exec(&s, "ALTER TABLE cp_orig RENAME TO cp_ren").await;
        h.exec(&s, "ALTER TABLE cp_ren RENAME COLUMN a TO a_new")
            .await;

        // 1. Conflicting DELETE on referenced PK, unique key, renamed composite target, and self-ref.
        for bad_sql in [
            "DELETE FROM p WHERE id = 1",
            "DELETE FROM p WHERE id = 3",
            "DELETE FROM p WHERE id IN (1, 2)",
            "UPDATE p SET id = 100 WHERE id = 1",
            "UPDATE p SET ucode = 'u1_new' WHERE id = 1",
            "INSERT INTO p (id, label, ucode) VALUES (1, 'one', 'u1') ON CONFLICT (id) DO UPDATE SET ucode = 'u1_alt'",
            "DELETE FROM cp_ren WHERE a_new = 1 AND b = 10",
            "UPDATE cp_ren SET b = 99 WHERE a_new = 1 AND b = 10",
            "DELETE FROM tree WHERE id = 1",
            "UPDATE tree SET id = 10 WHERE id = 1",
        ] {
            h.assert_err_state(&s, bad_sql, RdbErrorCode::ForeignKeyViolation, "23503")
                .await;
        }

        // Verify parent, child, and index lookups are completely unchanged (no partial writes).
        async fn assert_intact_after_reject(h: &RdbHarness, s: &RdbSessionContext) {
            assert_eq!(
                h.rows(s, "SELECT id, label, ucode FROM p ORDER BY id")
                    .await,
                vec![
                    vec![I4(1), t("one"), t("u1")],
                    vec![I4(2), t("two"), t("u2")],
                    vec![I4(3), t("three"), t("u3")],
                ]
            );
            assert_eq!(
                h.exec(s, "SELECT id FROM p WHERE label = 'one'").await.rows[0].values,
                vec![I4(1)]
            );
            assert_eq!(
                h.exec(s, "SELECT id FROM p WHERE label = 'two'").await.rows[0].values,
                vec![I4(2)]
            );
            assert_eq!(
                h.exec(s, "SELECT id FROM p WHERE ucode = 'u1'").await.rows[0].values,
                vec![I4(1)]
            );
            assert_eq!(
                h.rows(s, "SELECT id, pid, uref FROM c WHERE pid = 1 ORDER BY id")
                    .await,
                vec![vec![I4(10), I4(1), t("u1")]]
            );
            assert_eq!(
                h.rows(s, "SELECT id, pid, uref FROM c ORDER BY id").await,
                vec![
                    vec![I4(10), I4(1), t("u1")],
                    vec![I4(11), Null, Null],
                    vec![I4(12), I4(3), Null],
                ]
            );
            assert_eq!(
                h.rows(s, "SELECT a_new, b FROM cp_ren ORDER BY a_new, b")
                    .await,
                vec![vec![I4(1), I4(10)], vec![I4(1), I4(20)]]
            );
            assert_eq!(
                h.rows(s, "SELECT id, parent_id FROM tree ORDER BY id")
                    .await,
                vec![vec![I4(1), Null], vec![I4(2), I4(1)], vec![I4(3), I4(3)],]
            );
        }
        assert_intact_after_reject(&h, &s).await;

        // Reopen and verify persisted state matches before reopen.
        let h = h.reopen();
        assert_intact_after_reject(&h, &s).await;

        // 2. Statement rollback inside explicit BEGIN ... COMMIT preserves prior staged writes.
        let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(
            &txs,
            "INSERT INTO p (id, label, ucode) VALUES (4, 'four', 'u4')",
        )
        .await;
        h.assert_err_state(
            &txs,
            "DELETE FROM p WHERE id IN (1, 4)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.engine.commit_tx(&txs, tx_id).await.unwrap();
        assert_eq!(
            h.rows(&s, "SELECT id FROM p WHERE id IN (1, 4) ORDER BY id")
                .await,
            vec![vec![I4(1)], vec![I4(4)]]
        );

        // 3. Valid operations: non-key update, unrelated key delete, NULL ref ignored,
        //    self-referencing row delete, composite unrelated key delete.
        h.exec(&s, "UPDATE p SET label = 'one_v2' WHERE id = 1")
            .await;
        h.exec(&s, "DELETE FROM p WHERE id = 4").await;
        h.exec(&s, "DELETE FROM cp_ren WHERE a_new = 1 AND b = 20")
            .await;
        h.exec(&s, "DELETE FROM tree WHERE id = 3").await;
        // Multi-row delete of whole self-referencing hierarchy in one statement succeeds.
        h.exec(&s, "DELETE FROM tree").await;
        assert_eq!(h.exec(&s, "SELECT id FROM tree").await.rows.len(), 0);

        // 4. Same-transaction child-first deletion succeeds.
        let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&txs, "DELETE FROM c WHERE id = 12").await;
        h.exec(&txs, "DELETE FROM p WHERE id = 3").await;
        h.engine.commit_tx(&txs, tx_id).await.unwrap();
        assert_eq!(
            h.exec(&s, "SELECT id FROM p WHERE id = 3").await.rows.len(),
            0
        );

        // 5. Delete after removing child succeeds.
        h.exec(&s, "DELETE FROM c WHERE id = 10").await;
        h.exec(&s, "DELETE FROM p WHERE id = 1").await;
        // NULL-only child row (id=11) survives and does not block anything.
        assert_eq!(
            h.exec(&s, "SELECT id, pid FROM c").await.rows[0].values,
            vec![I4(11), Null]
        );

        // 6. Concurrent delete vs child insert in BOTH orders (ReadCommitted).
        // Order A: parent DELETE runs first (uncommitted) -> child INSERT fails 40001.
        let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_del, "DELETE FROM p WHERE id = 2").await;
        h.assert_err_state(
            &tx_ins,
            "INSERT INTO c (id, pid, uref) VALUES (20, 2, NULL)",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        h.engine.commit_tx(&tx_del, id_del).await.unwrap();
        // Retry after parent DELETE commits must fail with 23503 (no committed orphan).
        h.assert_err_state(
            &tx_ins,
            "INSERT INTO c (id, pid, uref) VALUES (20, 2, NULL)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.engine.rollback_tx(&tx_ins, id_ins).await.unwrap();
        assert_eq!(
            h.exec(&s, "SELECT id FROM c WHERE id = 20")
                .await
                .rows
                .len(),
            0
        );

        // Order B: child INSERT runs first (uncommitted) -> parent DELETE fails 40001.
        h.exec(
            &s,
            "INSERT INTO p (id, label, ucode) VALUES (5, 'five', 'u5')",
        )
        .await;
        let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(
            &tx_ins,
            "INSERT INTO c (id, pid, uref) VALUES (21, 5, 'u5')",
        )
        .await;
        h.assert_err_state(
            &tx_del,
            "DELETE FROM p WHERE id = 5",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
        // Retry after child INSERT commits must fail with 23503.
        h.assert_err_state(
            &tx_del,
            "DELETE FROM p WHERE id = 5",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.engine.rollback_tx(&tx_del, id_del).await.unwrap();
        assert_eq!(
            h.exec(&s, "SELECT id FROM p WHERE id = 5").await.rows.len(),
            1
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM c WHERE id = 21")
                .await
                .rows
                .len(),
            1
        );

        // Order C: unique non-PK referenced target — child INSERT vs parent DELETE.
        h.exec(
            &s,
            "INSERT INTO p (id, label, ucode) VALUES (6, 'six', 'u6')",
        )
        .await;
        let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(
            &tx_ins,
            "INSERT INTO c (id, pid, uref) VALUES (22, NULL, 'u6')",
        )
        .await;
        h.assert_err_state(
            &tx_del,
            "UPDATE p SET ucode = 'u6_x' WHERE id = 6",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
        h.assert_err_state(
            &tx_del,
            "UPDATE p SET ucode = 'u6_x' WHERE id = 6",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.engine.rollback_tx(&tx_del, id_del).await.unwrap();

        // Non-key parent UPDATE on PK-only table remains compatible with concurrent child INSERT.
        let (tx_upd, id_upd) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_upd, "UPDATE pk_p SET name = 'changed' WHERE id = 1")
            .await;
        h.exec(&tx_ins, "INSERT INTO pk_c (id, pid) VALUES (1, 1)")
            .await;
        h.engine.commit_tx(&tx_upd, id_upd).await.unwrap();
        h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
        assert_eq!(
            h.exec(&s, "SELECT name FROM pk_p WHERE id = 1").await.rows[0].values,
            vec![t("changed")]
        );
        assert_eq!(
            h.exec(&s, "SELECT pid FROM pk_c WHERE id = 1").await.rows[0].values,
            vec![I4(1)]
        );

        // Rolled-back parent DELETE releases reservation so waiting/retrying child INSERT succeeds.
        h.exec(
            &s,
            "INSERT INTO p (id, label, ucode) VALUES (7, 'seven', 'u7')",
        )
        .await;
        let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_del, "DELETE FROM p WHERE id = 7").await;
        assert_eq!(
            h.err(
                &tx_ins,
                "INSERT INTO c (id, pid, uref) VALUES (23, 7, 'u7')"
            )
            .await
            .code,
            RdbErrorCode::SerializationFailure
        );
        h.engine.rollback_tx(&tx_del, id_del).await.unwrap();
        h.exec(
            &tx_ins,
            "INSERT INTO c (id, pid, uref) VALUES (23, 7, 'u7')",
        )
        .await;
        h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
        assert_eq!(
            h.exec(&s, "SELECT id FROM c WHERE id = 23")
                .await
                .rows
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn drop_and_truncate_enforce_inbound_foreign_keys_across_reopen() {
        use rdb::catalog::{TableConstraint, codec::CatalogRecord};

        let h = RdbHarness::new();
        let s = RdbSessionContext::default();

        let fk_names = |h: &RdbHarness, db_id: u32, schema: &str, table: &str| -> Vec<String> {
            h.table(db_id, schema, table)
                .constraints
                .into_iter()
                .filter_map(|c| match c {
                    TableConstraint::ForeignKey { name, .. } => Some(name),
                    _ => None,
                })
                .collect()
        };
        let table_exists = |h: &RdbHarness, db_id: u32, schema: &str, table: &str| -> bool {
            h.engine
                .catalog()
                .get_table(db_id, schema, table)
                .unwrap()
                .is_some()
        };

        // 1. Default and explicit RESTRICT reject DROP/TRUNCATE on populated AND empty children,
        //    even with IF EXISTS and RESTART IDENTITY, preserving rows, index reads, FK metadata,
        //    and sequence state before and after reopen.
        h.exec_all(
            &s,
            &[
                "CREATE TABLE p (id SERIAL PRIMARY KEY, label TEXT NOT NULL)",
                "CREATE INDEX idx_p_label ON p (label)",
                "INSERT INTO p (label) VALUES ('one'), ('two')",
                "CREATE TABLE c_pop (id INT PRIMARY KEY, pid INT REFERENCES p(id))",
                "INSERT INTO c_pop (id, pid) VALUES (10, 1)",
                "CREATE TABLE p_empty (id SERIAL PRIMARY KEY, label TEXT NOT NULL)",
                "CREATE INDEX idx_pe_label ON p_empty (label)",
                "INSERT INTO p_empty (label) VALUES ('e1')",
                "CREATE TABLE c_empty (id INT PRIMARY KEY, pid INT REFERENCES p_empty(id))",
                // Renamed parent + cross-schema child referencing public.p_ren.
                "CREATE TABLE p_orig (id INT PRIMARY KEY, label TEXT NOT NULL)",
                "CREATE INDEX idx_pr_label ON p_orig (label)",
                "INSERT INTO p_orig (id, label) VALUES (1, 'r1')",
                "CREATE SCHEMA alt",
                "CREATE TABLE alt.c_cross (id INT PRIMARY KEY, pid INT REFERENCES p_orig(id))",
                "INSERT INTO alt.c_cross (id, pid) VALUES (1, 1)",
                // Cross-schema parent referenced from public.
                "CREATE TABLE alt.p_x (id INT PRIMARY KEY, label TEXT NOT NULL)",
                "INSERT INTO alt.p_x (id, label) VALUES (5, 'x1')",
                "CREATE TABLE c_from_pub (id INT PRIMARY KEY, pid INT REFERENCES alt.p_x(id))",
                // Self-only, unrelated, and unreferenced serial tables.
                "CREATE TABLE self_t (id SERIAL PRIMARY KEY, parent_id INT REFERENCES self_t(id))",
                "INSERT INTO self_t (parent_id) VALUES (NULL), (1)",
                "CREATE TABLE unrelated (id INT PRIMARY KEY, label TEXT NOT NULL)",
                "INSERT INTO unrelated (id, label) VALUES (1, 'u1')",
                "CREATE TABLE seq_ctrl (id SERIAL PRIMARY KEY, label TEXT NOT NULL)",
                "INSERT INTO seq_ctrl (label) VALUES ('a'), ('b')",
            ],
        )
        .await;
        h.exec(&s, "ALTER TABLE p_orig RENAME TO p_ren").await;
        let db_id = h.db_id(&s);

        let p_fks_before = fk_names(&h, db_id, "public", "c_pop");
        let pe_fks_before = fk_names(&h, db_id, "public", "c_empty");
        let pr_fks_before = fk_names(&h, db_id, "alt", "c_cross");
        let px_fks_before = fk_names(&h, db_id, "public", "c_from_pub");
        assert!(!p_fks_before.is_empty());
        assert!(!pe_fks_before.is_empty());
        assert!(!pr_fks_before.is_empty());
        assert!(!px_fks_before.is_empty());

        // Reject DROP TABLE (default, RESTRICT, IF EXISTS).
        for drop_sql in [
            "DROP TABLE p",
            "DROP TABLE p RESTRICT",
            "DROP TABLE IF EXISTS p",
            "DROP TABLE IF EXISTS p RESTRICT",
            "DROP TABLE p_empty",
            "DROP TABLE p_empty RESTRICT",
            "DROP TABLE p_ren",
            "DROP TABLE p_ren RESTRICT",
            "DROP TABLE alt.p_x",
            "DROP TABLE alt.p_x RESTRICT",
        ] {
            h.assert_err_state(
                &s,
                drop_sql,
                RdbErrorCode::DependentObjectsStillExist,
                "2BP01",
            )
            .await;
        }

        // Reject TRUNCATE TABLE (default, RESTRICT, CASCADE, RESTART IDENTITY).
        for trunc_sql in [
            "TRUNCATE TABLE p",
            "TRUNCATE TABLE p RESTRICT",
            "TRUNCATE TABLE p CASCADE",
            "TRUNCATE TABLE p RESTART IDENTITY",
            "TRUNCATE TABLE p RESTART IDENTITY RESTRICT",
            "TRUNCATE TABLE p RESTART IDENTITY CASCADE",
            "TRUNCATE TABLE p_empty",
            "TRUNCATE TABLE p_empty RESTRICT",
            "TRUNCATE TABLE p_empty CASCADE",
            "TRUNCATE TABLE p_ren",
            "TRUNCATE TABLE p_ren RESTRICT",
            "TRUNCATE TABLE p_ren CASCADE",
            "TRUNCATE TABLE alt.p_x",
            "TRUNCATE TABLE alt.p_x RESTRICT",
            "TRUNCATE TABLE alt.p_x CASCADE",
        ] {
            h.assert_err_state(&s, trunc_sql, RdbErrorCode::FeatureNotSupported, "0A000")
                .await;
        }

        // Contradictory options must fail syntax validation.
        for bad_syntax in [
            "DROP TABLE p RESTRICT CASCADE",
            "DROP TABLE p CASCADE RESTRICT",
            "TRUNCATE TABLE p CASCADE RESTRICT",
            "TRUNCATE TABLE p RESTRICT CASCADE",
            "TRUNCATE TABLE p RESTART IDENTITY CONTINUE IDENTITY",
        ] {
            h.assert_err_code(&s, bad_syntax, RdbErrorCode::SyntaxError)
                .await;
        }

        // Verify zero mutation before AND after reopen.
        let assert_rejected_intact = async |h: &RdbHarness| {
            assert_eq!(
                h.rows(&s, "SELECT id, label FROM p ORDER BY id").await,
                vec![vec![I4(1), t("one")], vec![I4(2), t("two")]]
            );
            assert_eq!(
                h.exec(&s, "SELECT id FROM p WHERE label = 'two'")
                    .await
                    .rows[0]
                    .values,
                vec![I4(2)]
            );
            assert_eq!(
                h.rows(&s, "SELECT id, pid FROM c_pop ORDER BY id").await,
                vec![vec![I4(10), I4(1)]]
            );
            assert_eq!(
                h.exec(&s, "SELECT id FROM p_empty WHERE label = 'e1'")
                    .await
                    .rows[0]
                    .values,
                vec![I4(1)]
            );
            assert_eq!(
                h.exec(&s, "SELECT id FROM p_ren WHERE label = 'r1'")
                    .await
                    .rows[0]
                    .values,
                vec![I4(1)]
            );
            assert_eq!(
                h.exec(&s, "SELECT id, pid FROM alt.c_cross").await.rows[0].values,
                vec![I4(1), I4(1)]
            );
            assert_eq!(
                h.exec(&s, "SELECT id, label FROM alt.p_x").await.rows[0].values,
                vec![I4(5), t("x1")]
            );
            assert_eq!(fk_names(h, db_id, "public", "c_pop"), p_fks_before);
            assert_eq!(fk_names(h, db_id, "public", "c_empty"), pe_fks_before);
            assert_eq!(fk_names(h, db_id, "alt", "c_cross"), pr_fks_before);
            assert_eq!(fk_names(h, db_id, "public", "c_from_pub"), px_fks_before);
        };
        assert_rejected_intact(&h).await;
        let h = h.reopen();
        assert_rejected_intact(&h).await;

        // Verify RESTART IDENTITY sequence was NOT reset after rejected TRUNCATE.
        let next_p = h
            .exec(&s, "INSERT INTO p (label) VALUES ('three') RETURNING id")
            .await;
        assert_eq!(next_p.rows[0].values, vec![I4(3)]);
        let next_pe = h
            .exec(&s, "INSERT INTO p_empty (label) VALUES ('e2') RETURNING id")
            .await;
        assert_eq!(next_pe.rows[0].values, vec![I4(2)]);

        // 2. Controls: IF EXISTS missing, self-only ref, unrelated table, identity options.
        for ok_sql in [
            "DROP TABLE IF EXISTS missing_tbl",
            "DROP TABLE IF EXISTS missing_tbl RESTRICT",
            "DROP TABLE IF EXISTS missing_tbl CASCADE",
            "TRUNCATE TABLE unrelated",
            "DROP TABLE unrelated",
            "TRUNCATE TABLE seq_ctrl CONTINUE IDENTITY",
            "TRUNCATE TABLE seq_ctrl RESTART IDENTITY",
            "TRUNCATE TABLE self_t RESTRICT",
        ] {
            h.exec(&s, ok_sql).await;
        }
        let after_restart = h
            .exec(
                &s,
                "INSERT INTO seq_ctrl (label) VALUES ('fresh') RETURNING id",
            )
            .await;
        assert_eq!(after_restart.rows[0].values, vec![I4(1)]);
        assert_eq!(h.exec(&s, "SELECT id FROM self_t").await.rows.len(), 0);
        h.exec(&s, "DROP TABLE self_t RESTRICT").await;
        assert!(!table_exists(&h, db_id, "public", "self_t"));

        // 3. Simulated concurrent catalog update (stale cached payload) causes DROP TABLE CASCADE
        //    to fail 40001 with ZERO reclamation or dependent FK removal.
        let expected_ver = h.bump_table_version_raw(db_id, "public", "p", 10);
        h.assert_err_state(
            &s,
            "DROP TABLE p CASCADE",
            RdbErrorCode::SerializationFailure,
            "40001",
        )
        .await;
        let h = h.reopen();
        assert_eq!(h.table(db_id, "public", "p").schema_version, expected_ver);
        assert_eq!(
            h.exec(&s, "SELECT id FROM p WHERE label = 'three'")
                .await
                .rows[0]
                .values,
            vec![I4(3)]
        );
        assert_eq!(fk_names(&h, db_id, "public", "c_pop"), p_fks_before);

        // 4. Explicit DROP TABLE CASCADE drops parent & its indexes, removes only dependent FK
        //    constraints referencing that parent, retains child tables & rows, and survives reopen.
        h.exec(&s, "DROP TABLE p_ren CASCADE").await;
        assert!(!table_exists(&h, db_id, "public", "p_ren"));
        assert!(
            h.exec(
                &s,
                "SELECT relname FROM pg_catalog.pg_class WHERE relname = 'idx_pr_label'"
            )
            .await
            .rows
            .is_empty(),
            "dropped parent index must be removed from pg_class"
        );
        assert!(table_exists(&h, db_id, "alt", "c_cross"));
        assert!(fk_names(&h, db_id, "alt", "c_cross").is_empty());
        assert_eq!(
            h.exec(&s, "SELECT id, pid FROM alt.c_cross").await.rows[0].values,
            vec![I4(1), I4(1)]
        );
        // Recreating old name does not hijack former child.
        h.exec(&s, "CREATE TABLE p_ren (id INT PRIMARY KEY)").await;
        h.exec(&s, "INSERT INTO alt.c_cross (id, pid) VALUES (2, 999)")
            .await;

        // Multi-FK child referencing both p and alt.p_x: dropping alt.p_x CASCADE preserves FK to p.
        h.exec(
            &s,
            "CREATE TABLE multi_c (id INT PRIMARY KEY, pid INT REFERENCES p(id), xid INT REFERENCES alt.p_x(id))",
        )
        .await;
        h.exec(&s, "DROP TABLE alt.p_x CASCADE").await;
        let multi_meta = h.table(db_id, "public", "multi_c");
        assert_eq!(multi_meta.constraints.len(), 1);
        assert!(matches!(
            &multi_meta.constraints[0],
            TableConstraint::ForeignKey {
                ref_schema,
                ref_table,
                ..
            } if ref_schema.eq_ignore_ascii_case("public") && ref_table.eq_ignore_ascii_case("p")
        ));

        // Concurrent TRUNCATE TABLE p vs DROP TABLE c_pop: multi_c still references p so TRUNCATE
        // must reject with 0A000 and never partially mutate p or c_pop's drop.
        let e1 = h.engine.clone();
        let e2 = h.engine.clone();
        let s1 = s.clone();
        let s2 = s.clone();
        let t1 =
            tokio::spawn(async move { e1.execute_statement(&s1, "TRUNCATE TABLE p", &[]).await });
        let t2 =
            tokio::spawn(async move { e2.execute_statement(&s2, "DROP TABLE c_pop", &[]).await });
        let (r1, r2) = tokio::join!(t1, t2);
        assert_eq!(
            r1.unwrap().unwrap_err().code,
            RdbErrorCode::FeatureNotSupported
        );
        assert!(r2.unwrap().is_ok());

        // Live dependency bypass check: a child inserted directly into _gamja.rdb.tables without
        // bumping schema_epoch must still block DROP/TRUNCATE on an otherwise unreferenced parent.
        h.exec(&s, "CREATE TABLE live_p (id INT PRIMARY KEY)").await;
        h.exec(&s, "INSERT INTO live_p (id) VALUES (1)").await;
        {
            let mut fake_child = h.table(db_id, "public", "live_p");
            fake_child.table_oid = fake_child.table_oid.saturating_add(500);
            fake_child.name = "live_c_direct".into();
            fake_child.constraints.push(TableConstraint::ForeignKey {
                name: "fk_live_direct".into(),
                columns: vec!["id".into()],
                ref_schema: "public".into(),
                ref_table: "live_p".into(),
                ref_columns: vec!["id".into()],
            });
            h.put_catalog_item(
                3,
                db_id,
                "table_key",
                "public.live_c_direct",
                &CatalogRecord::Table(fake_child),
            );
        }
        h.assert_err_code(
            &s,
            "DROP TABLE live_p",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;
        h.assert_err_code(
            &s,
            "TRUNCATE TABLE live_p",
            RdbErrorCode::FeatureNotSupported,
        )
        .await;
        assert_eq!(
            h.exec(&s, "SELECT id FROM live_p").await.rows[0].values,
            vec![I4(1)]
        );

        let h = h.reopen();
        assert!(!table_exists(&h, db_id, "public", "c_pop"));
        assert!(!table_exists(&h, db_id, "alt", "p_x"));
        assert_eq!(
            h.rows(&s, "SELECT id, pid FROM alt.c_cross ORDER BY id")
                .await,
            vec![vec![I4(1), I4(1)], vec![I4(2), I4(999)]]
        );
        // p still has multi_c referencing it, so TRUNCATE p stays rejected after reopen.
        h.assert_err_code(&s, "TRUNCATE TABLE p", RdbErrorCode::FeatureNotSupported)
            .await;
        assert_eq!(
            h.exec(&s, "SELECT id FROM p WHERE label = 'one'")
                .await
                .rows[0]
                .values,
            vec![I4(1)]
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM live_p").await.rows[0].values,
            vec![I4(1)]
        );
    }

    #[tokio::test]
    async fn add_constraint_validates_existing_rows_and_rejects_bad_defs() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        // 1. Exact issue #3056 fixture: both ALTERs must fail independently with 23514 / 23503.
        h.exec(&s, "CREATE TABLE p (id INT PRIMARY KEY)").await;
        h.exec(&s, "CREATE TABLE c (id INT PRIMARY KEY, v INT)")
            .await;
        h.exec(&s, "CREATE INDEX c_v_idx ON c (v)").await;
        h.exec(&s, "INSERT INTO c VALUES (1, -1)").await;
        let db_id = h.db_id(&s);

        let c_before = h.table(db_id, "public", "c");
        let c_raw_before = h.raw_rows(db_id, c_before.table_oid);
        let c_idx_before = h
            .engine
            .catalog()
            .list_indexes_for_table(db_id, c_before.table_oid)
            .unwrap();

        h.assert_err_state(
            &s,
            "ALTER TABLE c ADD CONSTRAINT nonnegative CHECK (v >= 0)",
            RdbErrorCode::CheckViolation,
            "23514",
        )
        .await;
        h.assert_err_state(
            &s,
            "ALTER TABLE c ADD CONSTRAINT parent_ref FOREIGN KEY (v) REFERENCES p(id)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;

        // Unchanged rows, catalog, schema_version, and indexes before and after reopen.
        let c_after_reject = h.table(db_id, "public", "c");
        assert_eq!(c_after_reject.constraints, c_before.constraints);
        assert_eq!(c_after_reject.schema_version, c_before.schema_version);
        assert_eq!(h.raw_rows(db_id, c_before.table_oid), c_raw_before);
        assert_eq!(
            h.engine
                .catalog()
                .list_indexes_for_table(db_id, c_before.table_oid)
                .unwrap(),
            c_idx_before
        );
        let h = h.reopen();
        let c_reopened = h.table(db_id, "public", "c");
        assert_eq!(c_reopened.constraints, c_before.constraints);
        assert_eq!(c_reopened.schema_version, c_before.schema_version);
        assert_eq!(h.raw_rows(db_id, c_before.table_oid), c_raw_before);
        assert_eq!(
            h.engine
                .catalog()
                .list_indexes_for_table(db_id, c_before.table_oid)
                .unwrap(),
            c_idx_before
        );
        assert_eq!(
            h.exec(&s, "SELECT id, v FROM c ORDER BY id").await.rows[0].values,
            vec![I4(1), I4(-1)]
        );

        // 2. Repair data, include NULL, install both constraints (incl. table-qualified CHECK),
        //    reopen, and verify enforcement on later writes.
        h.exec(&s, "INSERT INTO p VALUES (1)").await;
        h.exec(&s, "UPDATE c SET v = 1 WHERE id = 1").await;
        h.exec(&s, "INSERT INTO c VALUES (2, NULL)").await;
        h.exec(
            &s,
            "ALTER TABLE c ADD CONSTRAINT nonnegative CHECK (v >= 0)",
        )
        .await;
        h.exec(
            &s,
            "ALTER TABLE c ADD CONSTRAINT qual_check CHECK (c.v IS NULL OR c.v < 100)",
        )
        .await;
        h.exec(
            &s,
            "ALTER TABLE c ADD CONSTRAINT parent_ref FOREIGN KEY (v) REFERENCES p(id)",
        )
        .await;
        let h = h.reopen();
        let c_installed = h.table(db_id, "public", "c");
        assert!(c_installed.schema_version > c_before.schema_version);
        assert_eq!(c_installed.constraints.len(), 3);
        // Later NULL write passes both CHECK and FK.
        h.exec(&s, "INSERT INTO c VALUES (3, NULL)").await;
        // Later CHECK violations fail 23514.
        for bad in [
            "INSERT INTO c VALUES (4, -5)",
            "UPDATE c SET v = -2 WHERE id = 1",
            "INSERT INTO c VALUES (4, 150)",
        ] {
            h.assert_err_state(&s, bad, RdbErrorCode::CheckViolation, "23514")
                .await;
        }
        // Later FK violations fail 23503.
        for bad in [
            "INSERT INTO c VALUES (4, 99)",
            "UPDATE c SET v = 99 WHERE id = 1",
        ] {
            h.assert_err_state(&s, bad, RdbErrorCode::ForeignKeyViolation, "23503")
                .await;
        }
        // Newly installed FK also blocks parent DELETE with 23503.
        h.assert_err_state(
            &s,
            "DELETE FROM p WHERE id = 1",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;

        // 3. Empty table with invalid CHECK / FK definitions must fail at bind time.
        h.exec(&s, "CREATE TABLE empty_c (id INT PRIMARY KEY, v INT)")
            .await;
        h.exec(&s, "CREATE TABLE no_pk (x INT)").await;
        let empty_before = h.table(db_id, "public", "empty_c");
        for (bad, expected_code) in [
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_col CHECK (missing_col >= 0)",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_qual CHECK (other.v >= 0)",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_param CHECK (v > $1)",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_agg CHECK (count(*) > 0)",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_tbl FOREIGN KEY (v) REFERENCES missing_p(id)",
                RdbErrorCode::UndefinedTable,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_child FOREIGN KEY (missing_c) REFERENCES p(id)",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_ref FOREIGN KEY (v) REFERENCES p(missing_p)",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_nopk FOREIGN KEY (v) REFERENCES no_pk",
                RdbErrorCode::SyntaxError,
            ),
            (
                "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_arity FOREIGN KEY (id, v) REFERENCES p(id)",
                RdbErrorCode::SyntaxError,
            ),
        ] {
            let e = h.err(&s, bad).await;
            assert_eq!(e.code, expected_code, "unexpected error for {bad}: {e:?}");
        }
        let empty_after = h.table(db_id, "public", "empty_c");
        assert!(empty_after.constraints.is_empty());
        assert_eq!(empty_after.schema_version, empty_before.schema_version);

        // 4. Composite FK with MATCH SIMPLE NULL semantics.
        h.exec(&s, "CREATE TABLE cp (a INT, b INT, PRIMARY KEY (a, b))")
            .await;
        h.exec(&s, "CREATE TABLE cc (id INT PRIMARY KEY, pa INT, pb INT)")
            .await;
        h.exec(&s, "INSERT INTO cp VALUES (1, 10)").await;
        h.exec(&s, "INSERT INTO cc VALUES (1, 1, NULL)").await;
        h.exec(&s, "INSERT INTO cc VALUES (2, 1, 99)").await;
        h.assert_err_state(
            &s,
            "ALTER TABLE cc ADD CONSTRAINT cc_fk FOREIGN KEY (pa, pb) REFERENCES cp(a, b)",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        )
        .await;
        h.exec(&s, "UPDATE cc SET pb = 10 WHERE id = 2").await;
        h.exec(
            &s,
            "ALTER TABLE cc ADD CONSTRAINT cc_fk FOREIGN KEY (pa, pb) REFERENCES cp(a, b)",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO cc VALUES (3, 1, 99)")
                .await
                .sqlstate(),
            "23503"
        );
        h.exec(&s, "INSERT INTO cc VALUES (4, NULL, 99)").await;

        // 5. Self-referencing FK.
        h.exec(
            &s,
            "CREATE TABLE self_t (id INT PRIMARY KEY, parent_id INT)",
        )
        .await;
        h.exec(&s, "INSERT INTO self_t VALUES (1, 99)").await;
        assert_eq!(
            h.err(
                &s,
                "ALTER TABLE self_t ADD CONSTRAINT self_fk FOREIGN KEY (parent_id) REFERENCES self_t(id)"
            )
            .await
            .sqlstate(),
            "23503"
        );
        h.exec(&s, "UPDATE self_t SET parent_id = NULL WHERE id = 1")
            .await;
        h.exec(&s, "INSERT INTO self_t VALUES (2, 1)").await;
        h.exec(
            &s,
            "ALTER TABLE self_t ADD CONSTRAINT self_fk FOREIGN KEY (parent_id) REFERENCES self_t(id)",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO self_t VALUES (3, 99)")
                .await
                .sqlstate(),
            "23503"
        );
    }

    #[tokio::test]
    async fn add_constraint_fences_concurrent_writes_and_cas() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        let db_id = h.db_id(&s);
        h.exec_all(
            &s,
            &[
                "CREATE TABLE self_t (id INT PRIMARY KEY, parent_id INT)",
                "INSERT INTO self_t VALUES (1, NULL), (2, 1)",
                "CREATE TABLE empty_c (id INT PRIMARY KEY, v INT)",
            ],
        )
        .await;
        // 6. Concurrent writes, parent DELETE fence, and stale CAS at publication.
        h.exec(&s, "CREATE TABLE fp (id INT PRIMARY KEY)").await;
        h.exec(&s, "CREATE TABLE fc (id INT PRIMARY KEY, v INT)")
            .await;
        h.exec(&s, "INSERT INTO fp VALUES (1), (2)").await;
        h.exec(&s, "INSERT INTO fc VALUES (1, 1)").await;

        // 6a. Active child INSERT blocks ADD CONSTRAINT CHECK with 40001.
        let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_ins, "INSERT INTO fc VALUES (2, -5)").await;
        assert_eq!(
            h.err(&s, "ALTER TABLE fc ADD CONSTRAINT fc_pos CHECK (v >= 0)")
                .await
                .sqlstate(),
            "40001"
        );
        h.engine.rollback_tx(&tx_ins, id_ins).await.unwrap();

        // 6b. Active parent DELETE blocks ADD CONSTRAINT FK and inline ADD COLUMN FK with 40001.
        let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_del, "DELETE FROM fp WHERE id = 1").await;
        assert_eq!(
            h.err(
                &s,
                "ALTER TABLE fc ADD CONSTRAINT fc_fk FOREIGN KEY (v) REFERENCES fp(id)"
            )
            .await
            .sqlstate(),
            "40001"
        );
        let tbl = |n| h.table(db_id, "public", n);
        let add_pid = "ALTER TABLE fc ADD COLUMN pid INT DEFAULT 1 REFERENCES fp(id)";
        let (fc_pre, fp_pre) = (tbl("fc"), tbl("fp"));
        assert_eq!(h.err(&s, add_pid).await.sqlstate(), "40001");
        let (fc_post, fp_post) = (tbl("fc"), tbl("fp"));
        assert_eq!(
            (
                fc_post.columns.len(),
                fc_post.schema_version,
                fp_post.schema_version
            ),
            (
                fc_pre.columns.len(),
                fc_pre.schema_version,
                fp_pre.schema_version
            )
        );
        h.engine.rollback_tx(&tx_del, id_del).await.unwrap();

        // 6c. Stale catalog CAS at publication aborts 40001 with no partial constraint.
        let bumped_ver = h.bump_table_version_raw(db_id, "public", "fc", 10);
        assert_eq!(
            h.err(&s, "ALTER TABLE fc ADD CONSTRAINT fc_pos CHECK (v >= 0)")
                .await
                .sqlstate(),
            "40001"
        );
        let h = h.reopen();
        let fc_after_cas = h.table(db_id, "public", "fc");
        assert_eq!(fc_after_cas.schema_version, bumped_ver);
        assert!(fc_after_cas.constraints.is_empty());

        // 6d. Stale-schema-version child write staged after publication fails 40001 at commit.
        let fp_meta = h.table(db_id, "public", "fp");
        let old_fc_ver = fc_after_cas.schema_version;
        let old_fp_ver = fp_meta.schema_version;
        let (tx_stale_c, _id_stale_c) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_stale_p, _id_stale_p) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&s, "ALTER TABLE fc ADD CONSTRAINT fc_pos CHECK (v >= 0)")
            .await;
        h.exec(
            &s,
            "ALTER TABLE fc ADD CONSTRAINT fc_fk FOREIGN KEY (v) REFERENCES fp(id)",
        )
        .await;
        let int4 = contracts::rdb::RdbColumnType::Int4;
        let stale_c_key = RdbHarness::pk_key(db_id, fc_after_cas.table_oid, &[I4(99)]);
        let stale_p_key = RdbHarness::pk_key(db_id, fp_meta.table_oid, &[I4(1)]);
        h.assert_stale_stage_rejected(
            &tx_stale_c,
            tx_stale_c.tx_id.unwrap(),
            stale_c_key.clone(),
            old_fc_ver,
            &[int4.clone(), int4.clone()],
            &[I4(99), I4(-1)],
        )
        .await;
        h.assert_stale_stage_rejected(
            &tx_stale_p,
            tx_stale_p.tx_id.unwrap(),
            stale_p_key.clone(),
            old_fp_ver,
            std::slice::from_ref(&int4),
            &[I4(1)],
        )
        .await;
        assert_eq!(
            h.rows(&s, "SELECT id, v FROM fc ORDER BY id").await,
            vec![vec![I4(1), I4(1)]]
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM fp ORDER BY id").await.rows.len(),
            2
        );

        // 6e. Inline ADD COLUMN FK fences child/parent, rejects stale versions, and deduplicates self-ref.
        let tbl = |n| h.table(db_id, "public", n);
        let add_pid = "ALTER TABLE fc ADD COLUMN pid INT DEFAULT 1 REFERENCES fp(id)";
        let add_self = "ALTER TABLE self_t ADD COLUMN self_ref INT DEFAULT 1 REFERENCES self_t(id)";
        let fc_raw_before = h.raw_rows(db_id, fc_after_cas.table_oid);
        let (fc_v, fp_v) = (tbl("fc").schema_version, tbl("fp").schema_version);
        let (tx_c, id_c) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_c, "INSERT INTO fc VALUES (2, 1)").await;
        assert_eq!(h.err(&s, add_pid).await.sqlstate(), "40001");
        h.engine.rollback_tx(&tx_c, id_c).await.unwrap();
        let (tx_sp, id_sp) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (tx_sc, id_sc) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&s, add_pid).await;
        assert_eq!(
            (tbl("fc").schema_version, tbl("fp").schema_version),
            (fc_v + 1, fp_v + 1)
        );
        assert_eq!(h.raw_rows(db_id, fc_after_cas.table_oid), fc_raw_before);
        assert_eq!(
            h.rows(&s, "SELECT id, v, pid FROM fc").await,
            vec![vec![I4(1), I4(1), I4(1)]]
        );
        for (tx, id, key, ver, types, vals) in [
            (
                &tx_sp,
                id_sp,
                stale_p_key,
                fp_v,
                vec![int4.clone()],
                vec![I4(1)],
            ),
            (
                &tx_sc,
                id_sc,
                stale_c_key,
                fc_v,
                vec![int4.clone(), int4],
                vec![I4(99), I4(1)],
            ),
        ] {
            h.assert_stale_stage_rejected(tx, id, key, ver, &types, &vals)
                .await;
        }
        let (tx_self, id_self) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_self, "DELETE FROM self_t WHERE id = 2").await;
        assert_eq!(h.err(&s, add_self).await.sqlstate(), "40001");
        h.engine.rollback_tx(&tx_self, id_self).await.unwrap();
        h.exec(&s, add_self).await;
        assert_eq!(
            h.exec(&s, "SELECT self_ref FROM self_t").await.rows.len(),
            2
        );
        let add_empty_uniq =
            "ALTER TABLE empty_c ADD COLUMN pid INT UNIQUE DEFAULT 1 REFERENCES fp(id)";
        let (ec_pre, fp_pre) = (tbl("empty_c"), tbl("fp"));
        let (tx_ud, id_ud) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&tx_ud, "DELETE FROM fp WHERE id = 2").await;
        assert_eq!(h.err(&s, add_empty_uniq).await.sqlstate(), "40001");
        let (ec_post, fp_post) = (tbl("empty_c"), tbl("fp"));
        assert_eq!(
            (
                ec_post.columns.len(),
                ec_post.schema_version,
                fp_post.schema_version
            ),
            (
                ec_pre.columns.len(),
                ec_pre.schema_version,
                fp_pre.schema_version
            )
        );
        h.engine.rollback_tx(&tx_ud, id_ud).await.unwrap();
        h.exec(&s, add_empty_uniq).await;
        assert_eq!(
            (tbl("empty_c").schema_version, tbl("fp").schema_version),
            (ec_pre.schema_version + 1, fp_pre.schema_version + 1)
        );
    }

    #[tokio::test]
    async fn create_table_binds_constraints_and_resolves_schemas() {
        let h = RdbHarness::new();
        let s = RdbSessionContext::default();
        let db_id = h.db_id(&s);
        h.exec_all(
            &s,
            &[
                "CREATE TABLE p (id INT PRIMARY KEY)",
                "INSERT INTO p VALUES (1)",
                "CREATE TABLE no_pk (x INT)",
                "CREATE TABLE cp (a INT, b INT, PRIMARY KEY (a, b))",
                "INSERT INTO cp VALUES (1, 10)",
            ],
        )
        .await;
        // 7. CREATE TABLE binds CHECK and FOREIGN KEY definitions (including inline forms)
        //    before publishing the table or any backing unique indexes, while allowing self-refs.
        let idx_names_before: Vec<String> = h
            .engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .into_iter()
            .map(|ix| ix.name)
            .collect();
        for (bad, expected_code) in [
            (
                "CREATE TABLE bad_c (id INT PRIMARY KEY, CHECK (missing_col >= 0))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_c (id INT PRIMARY KEY, code TEXT UNIQUE, CHECK (missing_col >= 0))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (missing_col >= 0))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (other.v >= 0))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (v > $1))",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (count(*) > 0))",
                RdbErrorCode::FeatureNotSupported,
            ),
            (
                "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT REFERENCES public.missing_p(id))",
                RdbErrorCode::UndefinedTable,
            ),
            (
                "CREATE TABLE bad_f (id INT PRIMARY KEY, code TEXT UNIQUE, v INT REFERENCES public.missing_p(id))",
                RdbErrorCode::UndefinedTable,
            ),
            (
                "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT, FOREIGN KEY (missing_c) REFERENCES p(id))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT REFERENCES p(missing_p))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT REFERENCES no_pk)",
                RdbErrorCode::SyntaxError,
            ),
            (
                "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT, FOREIGN KEY (id, v) REFERENCES p(id))",
                RdbErrorCode::SyntaxError,
            ),
            (
                "CREATE TABLE bad_self_nopk (id INT, parent_id INT REFERENCES bad_self_nopk)",
                RdbErrorCode::SyntaxError,
            ),
            (
                "CREATE TABLE bad_self_col (id INT PRIMARY KEY, parent_id INT REFERENCES bad_self_col(missing_col))",
                RdbErrorCode::UndefinedColumn,
            ),
            (
                "CREATE TABLE bad_self_schema (id INT PRIMARY KEY, parent_id INT REFERENCES other_s.bad_self_schema(id))",
                RdbErrorCode::UndefinedTable,
            ),
        ] {
            let e = h.err(&s, bad).await;
            assert_eq!(e.code, expected_code, "unexpected error for {bad}: {e:?}");
        }
        for tail in [
            "NOT NULL NULL",
            "NULL NOT NULL",
            "DEFAULT 1 NOT NULL DEFAULT 2",
            "DEFAULT 1 DEFAULT 2",
            "DEFAULT NULL NOT NULL NULL",
        ] {
            let sql = format!("CREATE TABLE bad_col (id INT PRIMARY KEY, v INT {tail})");
            assert_eq!(h.err(&s, &sql).await.sqlstate(), "42601", "{tail}");
        }
        for absent in [
            "bad_c",
            "bad_f",
            "bad_self_nopk",
            "bad_self_col",
            "bad_self_schema",
            "bad_col",
        ] {
            assert!(
                h.engine
                    .catalog()
                    .get_table(db_id, "public", absent)
                    .unwrap()
                    .is_none(),
                "rejected table {absent} must not be published"
            );
        }
        let idx_names_after: Vec<String> = h
            .engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .into_iter()
            .map(|ix| ix.name)
            .collect();
        assert_eq!(idx_names_after, idx_names_before);

        // Corrected CREATE with the same names succeeds, IF NOT EXISTS still short-circuits,
        // and valid CHECK / FK definitions enforce on subsequent DML.
        h.exec(
            &s,
            "CREATE TABLE bad_c (id INT PRIMARY KEY, code TEXT UNIQUE, v INT CHECK (bad_c.v >= 0))",
        )
        .await;
        h.exec(
            &s,
            "CREATE TABLE IF NOT EXISTS bad_c (id INT PRIMARY KEY, CHECK (missing_col >= 0))",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO bad_c VALUES (1, 'a', -1)")
                .await
                .sqlstate(),
            "23514"
        );
        h.exec(&s, "INSERT INTO bad_c VALUES (1, 'a', 0)").await;
        h.exec_all(&s, &["CREATE TABLE ok_col (id INT PRIMARY KEY, dn INT DEFAULT NULL, d1 INT DEFAULT 1 NOT NULL, d2 INT NOT NULL DEFAULT (1 + 1))", "INSERT INTO ok_col (id) VALUES (1)"]).await;
        assert_eq!(
            h.exec(&s, "SELECT dn, d1, d2 FROM ok_col").await.rows[0].values,
            vec![Null, I4(1), I4(2)]
        );
        for bad in [
            "INSERT INTO ok_col (id, d1) VALUES (2, NULL)",
            "INSERT INTO ok_col (id) VALUES (NULL)",
        ] {
            h.assert_err_code(&s, bad, RdbErrorCode::NotNullViolation)
                .await;
        }

        h.exec(
            &s,
            "CREATE TABLE bad_f (id INT PRIMARY KEY, code TEXT UNIQUE, v INT REFERENCES p(id))",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO bad_f VALUES (1, 'a', 999)")
                .await
                .sqlstate(),
            "23503"
        );
        h.exec(&s, "INSERT INTO bad_f VALUES (1, 'a', 1)").await;

        // Valid self-referencing and composite foreign keys on CREATE TABLE.
        h.exec(
            &s,
            "CREATE TABLE create_self (id INT PRIMARY KEY, parent_id INT REFERENCES create_self(id))",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO create_self VALUES (1, 99)")
                .await
                .sqlstate(),
            "23503"
        );
        h.exec(&s, "INSERT INTO create_self VALUES (1, NULL)").await;
        h.exec(&s, "INSERT INTO create_self VALUES (2, 1)").await;
        h.exec(
            &s,
            "CREATE TABLE create_self_pk (id INT PRIMARY KEY, parent_id INT REFERENCES create_self_pk)",
        )
        .await;
        h.exec(
            &s,
            "CREATE TABLE create_cc (id INT PRIMARY KEY, pa INT, pb INT, FOREIGN KEY (pa, pb) REFERENCES cp(a, b))",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO create_cc VALUES (1, 1, 99)")
                .await
                .sqlstate(),
            "23503"
        );
        h.exec(&s, "INSERT INTO create_cc VALUES (1, 1, 10)").await;
        h.exec(
            &s,
            "CREATE TABLE create_self_cc (a INT, b INT, pa INT, pb INT, PRIMARY KEY (a, b), FOREIGN KEY (pa, pb) REFERENCES create_self_cc(a, b))",
        )
        .await;
        assert_eq!(
            h.err(&s, "INSERT INTO create_self_cc VALUES (1, 1, 1, 99)")
                .await
                .sqlstate(),
            "23503"
        );
        h.exec(&s, "INSERT INTO create_self_cc VALUES (1, 1, NULL, NULL)")
            .await;
        h.exec(&s, "INSERT INTO create_self_cc VALUES (2, 1, 1, 1)")
            .await;

        // 8. Unqualified REFERENCES resolve against the active session schema across inline,
        //    table-level, and ALTER TABLE declarations; explicit schemas stay pinned, later
        //    session schema changes cannot retarget existing FKs, and inbound restrictions
        //    hit the resolved parent.
        let mut tenant_s = s.clone();
        tenant_s.schema = "tenant".into();
        tenant_s.search_path = vec!["tenant".into()];
        let mut other_s = s.clone();
        other_s.schema = "other".into();
        other_s.search_path = vec!["other".into()];
        h.exec(&s, "CREATE SCHEMA tenant").await;
        h.exec(&s, "CREATE SCHEMA other").await;
        h.exec(&s, "CREATE TABLE public.p_s (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO public.p_s VALUES (1)").await;
        h.exec(&s, "CREATE TABLE tenant.p_s (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO tenant.p_s VALUES (2)").await;

        let cases = [
            (
                &s,
                "public",
                "pub_inline",
                "CREATE TABLE pub_inline (id INT PRIMARY KEY, pid INT REFERENCES p_s(id))",
                None,
                "public",
                1,
                2,
            ),
            (
                &tenant_s,
                "tenant",
                "t_inline_omit",
                "CREATE TABLE t_inline_omit (id INT PRIMARY KEY, pid INT REFERENCES p_s(id))",
                None,
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_tbl_omit",
                "CREATE TABLE t_tbl_omit (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p_s(id))",
                None,
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_alt_omit",
                "CREATE TABLE t_alt_omit (id INT PRIMARY KEY, pid INT)",
                Some(
                    "ALTER TABLE t_alt_omit ADD CONSTRAINT fk FOREIGN KEY (pid) REFERENCES p_s(id)",
                ),
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_addcol_omit",
                "CREATE TABLE t_addcol_omit (id INT PRIMARY KEY)",
                Some("ALTER TABLE t_addcol_omit ADD COLUMN pid INT REFERENCES p_s(id)"),
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_inline_ten",
                "CREATE TABLE t_inline_ten (id INT PRIMARY KEY, pid INT REFERENCES tenant.p_s(id))",
                None,
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_tbl_ten",
                "CREATE TABLE t_tbl_ten (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES tenant.p_s(id))",
                None,
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_alt_ten",
                "CREATE TABLE t_alt_ten (id INT PRIMARY KEY, pid INT)",
                Some(
                    "ALTER TABLE t_alt_ten ADD CONSTRAINT fk FOREIGN KEY (pid) REFERENCES tenant.p_s(id)",
                ),
                "tenant",
                2,
                1,
            ),
            (
                &tenant_s,
                "tenant",
                "t_inline_pub",
                "CREATE TABLE t_inline_pub (id INT PRIMARY KEY, pid INT REFERENCES public.p_s(id))",
                None,
                "public",
                1,
                2,
            ),
            (
                &tenant_s,
                "tenant",
                "t_tbl_pub",
                "CREATE TABLE t_tbl_pub (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES public.p_s(id))",
                None,
                "public",
                1,
                2,
            ),
            (
                &tenant_s,
                "tenant",
                "t_alt_pub",
                "CREATE TABLE t_alt_pub (id INT PRIMARY KEY, pid INT)",
                Some(
                    "ALTER TABLE t_alt_pub ADD CONSTRAINT fk FOREIGN KEY (pid) REFERENCES public.p_s(id)",
                ),
                "public",
                1,
                2,
            ),
        ];
        for (
            sess,
            child_schema,
            child_name,
            create_sql,
            alter_sql,
            want_ref_schema,
            ok_key,
            bad_key,
        ) in cases
        {
            h.exec(sess, create_sql).await;
            if let Some(sql) = alter_sql {
                h.exec(sess, sql).await;
            }
            let meta = h.table(db_id, child_schema, child_name);
            assert!(
                meta.constraints.iter().any(|c| matches!(
                    c,
                    rdb::catalog::TableConstraint::ForeignKey {
                        ref_schema,
                        ref_table,
                        ..
                    } if ref_schema == want_ref_schema && ref_table == "p_s"
                )),
                "expected {child_schema}.{child_name} FK -> {want_ref_schema}.p_s, got {:?}",
                meta.constraints
            );
            h.exec(
                sess,
                &format!("INSERT INTO {child_schema}.{child_name} VALUES (10, {ok_key})"),
            )
            .await;
            assert_eq!(
                h.err(
                    sess,
                    &format!("INSERT INTO {child_schema}.{child_name} VALUES (11, {bad_key})")
                )
                .await
                .sqlstate(),
                "23503",
                "wrong FK target for {child_schema}.{child_name}"
            );
        }

        // Reopen and verify later session schema changes cannot retarget existing FKs.
        let h = h.reopen();
        for (sess, child_schema, child_name, ok_key, bad_key) in [
            (&tenant_s, "public", "pub_inline", 1, 2),
            (&s, "tenant", "t_inline_omit", 2, 1),
            (&other_s, "tenant", "t_tbl_omit", 2, 1),
            (&s, "tenant", "t_alt_omit", 2, 1),
            (&other_s, "tenant", "t_addcol_omit", 2, 1),
            (&s, "tenant", "t_inline_pub", 1, 2),
            (&other_s, "tenant", "t_alt_pub", 1, 2),
        ] {
            h.exec(
                sess,
                &format!("INSERT INTO {child_schema}.{child_name} VALUES (20, {ok_key})"),
            )
            .await;
            assert_eq!(
                h.err(
                    sess,
                    &format!("INSERT INTO {child_schema}.{child_name} VALUES (21, {bad_key})")
                )
                .await
                .sqlstate(),
                "23503",
                "retargeted FK for {child_schema}.{child_name}"
            );
        }

        // Inbound restrictions hit the resolved parent (and leave the unrelated same-named table free).
        h.exec(&s, "CREATE TABLE public.p_inb (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO public.p_inb VALUES (1)").await;
        h.exec(&s, "CREATE TABLE tenant.p_inb (id INT PRIMARY KEY)")
            .await;
        h.exec(&s, "INSERT INTO tenant.p_inb VALUES (2)").await;
        h.exec(
            &tenant_s,
            "CREATE TABLE c_inb (id INT PRIMARY KEY, pid INT REFERENCES p_inb(id))",
        )
        .await;
        h.exec(&tenant_s, "INSERT INTO c_inb VALUES (1, 2)").await;
        assert_eq!(
            h.err(&tenant_s, "DELETE FROM tenant.p_inb WHERE id = 2")
                .await
                .sqlstate(),
            "23503"
        );
        h.assert_err_code(
            &tenant_s,
            "DROP TABLE tenant.p_inb",
            RdbErrorCode::DependentObjectsStillExist,
        )
        .await;
        h.exec(&s, "DELETE FROM public.p_inb WHERE id = 1").await;
        h.exec(&s, "DROP TABLE public.p_inb").await;

        // Valid self-reference in non-public schema.
        h.exec(
            &tenant_s,
            "CREATE TABLE t_self (id INT PRIMARY KEY, pid INT REFERENCES t_self(id))",
        )
        .await;
        assert_eq!(
            h.err(&tenant_s, "INSERT INTO t_self VALUES (1, 99)")
                .await
                .sqlstate(),
            "23503"
        );
        h.exec(&tenant_s, "INSERT INTO t_self VALUES (1, NULL)")
            .await;
        h.exec(&tenant_s, "INSERT INTO t_self VALUES (2, 1)").await;

        // No fallback to public when the parent only exists in public.
        h.exec(&s, "CREATE TABLE public.p_pub_only (id INT PRIMARY KEY)")
            .await;
        h.assert_err_code(
            &tenant_s,
            "CREATE TABLE t_no_fallback (id INT PRIMARY KEY, pid INT REFERENCES p_pub_only(id))",
            RdbErrorCode::UndefinedTable,
        )
        .await;
    }
}
