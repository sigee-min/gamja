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
    let s5 = r#"WITH q AS (SELECT 1 AS n), "Q" AS (SELECT 2 AS n) SELECT q.n, "Q".n FROM q CROSS JOIN "Q""#;
    let s6 = r#"WITH q AS (SELECT 1 AS n), "Q" AS (SELECT 2 AS n), r AS (WITH "Q" AS (SELECT 3 AS n) SELECT q.n, "Q".n AS qm FROM q CROSS JOIN "Q") SELECT q.n, "Q".n, r.qm FROM q CROSS JOIN "Q" CROSS JOIN r"#;
    for (sql, want) in [
        (s1, vec![I8(2)]),
        (s2, vec![I8(4)]),
        (s3, vec![I8(1), I8(2)]),
        (s4, vec![I8(1), I8(11)]),
        (s5, vec![I8(1), I8(2)]),
        (s6, vec![I8(1), I8(2), I8(3)]),
    ] {
        assert_eq!(h.rows(&s, sql).await, vec![want], "{sql}");
    }
    let plan = h.explain(&s, s5).await;
    assert_eq!(plan, "GamjaRdbPlan: CTE on q CROSS JOIN CTE on Q", "{s5}");
    assert!(
        h.explain(&s, r#"WITH "Q" AS (SELECT 1 AS n) SELECT n FROM "Q""#)
            .await
            .starts_with("GamjaRdbPlan: Select(")
    );
    let e1 = "WITH q AS (SELECT 1 / 0 AS n), q AS (SELECT 2 AS n) SELECT n FROM q";
    let e2 = "WITH r AS (WITH q AS (SELECT 1 / 0 AS n), Q AS (SELECT 2 / 0 AS n) SELECT n FROM q) SELECT n FROM r";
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
            r#"WITH t AS (SELECT 1 AS n) SELECT "X".* FROM t AS x"#.into(),
            Err("42P01"),
        ),
        (
            r#"WITH t AS (SELECT 1 AS n) SELECT "X".* FROM t AS x WHERE false"#.into(),
            Err("42P01"),
        ),
        (
            r#"WITH t AS (SELECT 1 AS n) SELECT "X".* FROM t AS "X""#.into(),
            Ok((&[("n", 20)][..], 1)),
        ),
        (
            r#"WITH a AS (SELECT 1 AS n), b AS (SELECT 2 AS m) SELECT "X".* FROM a AS x CROSS JOIN b AS "X""#.into(),
            Ok((&[("m", 20)][..], 1)),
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

    // Canonical PostgreSQL types: scalars, arrays, aliases, unknowns, and Describe metadata.
    use contracts::rdb::RdbColumnType as T;
    let pg = [
        (16, "bool", 1, T::Bool, Some(1000)),
        (17, "bytea", -1, T::Bytea, None),
        (20, "int8", 8, T::Int8, Some(1016)),
        (21, "int2", 2, T::Int2, Some(1005)),
        (23, "int4", 4, T::Int4, Some(1007)),
        (25, "text", -1, T::Text, Some(1009)),
        (700, "float4", 4, T::Float4, Some(1021)),
        (701, "float8", 8, T::Float8, Some(1022)),
        (1114, "timestamp", 8, T::Timestamp, None),
        (1184, "timestamptz", 8, T::Timestamptz, None),
        (1700, "numeric", -1, T::Numeric, None),
        (2950, "uuid", 16, T::Uuid, None),
        (3802, "jsonb", -1, T::Jsonb, None),
        (16385, "vector", -1, T::Vector(None), None),
    ];
    let want_b: Vec<_> = pg.iter().map(|&(o, n, l, _, _)| (o, n, l)).collect();
    assert_eq!(T::PG_BUILTINS, want_b.as_slice());
    let mut desc = vec![(1043, T::Text)];
    for (oid, name, len, ty, arr_oid) in pg {
        let (arr, ao) = (T::Array(Box::new(ty.clone())), arr_oid.unwrap_or(2277));
        assert_eq!(ty.pg_type_oid(), oid);
        assert_eq!(ty.pg_type_name(), name);
        assert_eq!(T::pg_type_size(oid), len);
        assert_eq!(T::from_pg_oid(oid), Some(ty.clone()));
        assert_eq!(arr.pg_type_oid(), ao);
        assert_eq!(arr.pg_type_name(), format!("{name}[]"));
        assert_eq!(T::from_pg_oid(ao), arr_oid.map(|_| arr.clone()));
        desc.push((oid, ty));
        if let Some(a) = arr_oid {
            desc.push((a, arr));
        }
    }
    for (oid, want) in [(1043, Some(T::Text)), (0, None), (2277, None), (999, None)] {
        assert_eq!((T::from_pg_oid(oid), T::pg_type_size(oid)), (want, -1));
    }
    assert_eq!(T::Vector(Some(3)).pg_type_oid(), 16385);
    assert_eq!(T::Vector(Some(3)).pg_type_name(), "vector(3)");
    for (poid, want) in desc {
        let r = h.engine.describe_statement(&s, "SELECT $1", &[poid]).await;
        let c = &r.unwrap().columns[0];
        assert_eq!((&c.col_type, c.type_oid), (&want, want.pg_type_oid()));
    }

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
                format!("INSERT INTO {tbl} (id, label) VALUES (NULLIF(1, 1), 'e') RETURNING id"),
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

    // Malformed JOIN ON, empty IN/NOT IN, and malformed ARRAY fail with 42601 before table lookup.
    for sql in [
        "SELECT 1 FROM dup_target_t a JOIN pc b",
        "SELECT 1 FROM dup_target_t a INNER JOIN pc b",
        "SELECT 1 FROM dup_target_t a LEFT JOIN pc b",
        "SELECT 1 FROM dup_target_t a LEFT OUTER JOIN pc b",
        "SELECT 1 FROM dup_target_t a RIGHT JOIN pc b",
        "SELECT 1 FROM dup_target_t a RIGHT OUTER JOIN pc b",
        "SELECT 1 FROM dup_target_t a CROSS JOIN pc b ON FALSE",
        "SELECT 1 FROM dup_target_t a, pc b ON FALSE",
        "SELECT 1 IN ()",
        "SELECT 1 NOT IN ()",
        "SELECT id FROM dup_target_t WHERE id NOT IN ()",
        "SELECT 1 IN (/* empty */)",
        "SELECT 1 NOT IN (/* empty */)",
        "SELECT 1 IN (-- c\n)",
        "SELECT 1 NOT IN (-- c\n)",
        "SELECT 1 FROM no_such_a LEFT JOIN no_such_b",
        "SELECT 1 FROM no_such_a CROSS JOIN no_such_b ON FALSE",
        "SELECT id FROM no_such_a WHERE id NOT IN ()",
        "SELECT ARRAY 1",
        "SELECT ARRAY (1 + 2)",
        "SELECT array 1",
        "SELECT ARRAY",
        "SELECT ARRAY;",
        "SELECT ARRAY(SELECT 1)",
        "SELECT ARRAY 1 FROM no_such_a",
    ] {
        h.assert_err_state(&s, sql, RdbErrorCode::SyntaxError, "42601")
            .await;
    }
    for (sql, want) in [
        ("SELECT 1 FROM dup_target_t a, pc b", vec![vec![I8(1)]; 4]),
        (
            "SELECT 1 FROM dup_target_t a CROSS JOIN pc b",
            vec![vec![I8(1)]; 4],
        ),
        (
            "SELECT a.id, b.id FROM dup_target_t a LEFT JOIN pc b ON a.id = b.id ORDER BY a.id",
            vec![vec![I4(1), I4(1)], vec![I4(2), Null]],
        ),
        (
            "SELECT a.id, b.id FROM dup_target_t a RIGHT JOIN pc b ON a.id = b.id ORDER BY b.id",
            vec![vec![I4(1), I4(1)], vec![Null, I4(3)]],
        ),
        ("SELECT 1 IN (1, NULL)", vec![vec![RdbValue::Bool(true)]]),
        ("SELECT 2 IN (1, NULL)", vec![vec![Null]]),
        (
            "SELECT 1 NOT IN (1, NULL)",
            vec![vec![RdbValue::Bool(false)]],
        ),
        ("SELECT 2 NOT IN (1, NULL)", vec![vec![Null]]),
        ("SELECT NULL IN (1, 2)", vec![vec![Null]]),
        ("SELECT NULL NOT IN (1, 2)", vec![vec![Null]]),
        ("SELECT ARRAY[]", vec![vec![RdbValue::Array(vec![])]]),
        (
            "SELECT ARRAY[1, 2 + 3]",
            vec![vec![RdbValue::Array(vec![I8(1), I8(5)])]],
        ),
        (
            "SELECT ARRAY[2] < ARRAY[10]",
            vec![vec![RdbValue::Bool(true)]],
        ),
        (
            "SELECT ARRAY['a,b'] = ARRAY['a','b']",
            vec![vec![RdbValue::Bool(false)]],
        ),
        (
            "SELECT ARRAY[1, 2] < ARRAY[1, 2, 3], ARRAY[ARRAY[1], ARRAY[4]] > ARRAY[ARRAY[1, 2]], ARRAY[ARRAY[1, 2]] < ARRAY[ARRAY[1], ARRAY[2]], ARRAY[1, 2] < ARRAY[ARRAY[1, 2]]",
            vec![vec![RdbValue::Bool(true); 4]],
        ),
        (
            "SELECT ARRAY[NULL] = ARRAY['NULL'], ARRAY[NULL] > ARRAY['NULL'], ARRAY[NULL] = ARRAY[NULL], NULL = ARRAY[NULL], ARRAY[9007199254740992::numeric] < ARRAY[9007199254740993::numeric], ARRAY[1.0::numeric] = ARRAY[1.00::numeric]",
            vec![vec![
                RdbValue::Bool(false),
                RdbValue::Bool(true),
                RdbValue::Bool(true),
                Null,
                RdbValue::Bool(true),
                RdbValue::Bool(true),
            ]],
        ),
        (
            "SELECT CASE WHEN a.id = 1 AND b.id = 1 THEN ARRAY[10] WHEN a.id = 1 THEN ARRAY[2] WHEN b.id = 1 THEN ARRAY[1, 10] ELSE ARRAY[1, 2] END AS arr FROM dup_target_t a CROSS JOIN pc b ORDER BY arr",
            vec![
                vec![RdbValue::Array(vec![I8(1), I8(2)])],
                vec![RdbValue::Array(vec![I8(1), I8(10)])],
                vec![RdbValue::Array(vec![I8(2)])],
                vec![RdbValue::Array(vec![I8(10)])],
            ],
        ),
        (
            "SELECT CASE WHEN id = 1 THEN ARRAY[NULL] ELSE NULL END AS arr FROM dup_target_t ORDER BY arr",
            vec![vec![RdbValue::Array(vec![Null])], vec![Null]],
        ),
        (
            r#"WITH t AS (SELECT 1 AS "array") SELECT "array" FROM t"#,
            vec![vec![I8(1)]],
        ),
        (
            r#"WITH t AS (SELECT 2 AS "ARRAY") SELECT "ARRAY" FROM t"#,
            vec![vec![I8(2)]],
        ),
        (
            r#"WITH t AS (SELECT 1 AS "array", 2 AS "ARRAY") SELECT "array", "ARRAY" FROM t"#,
            vec![vec![I8(1), I8(2)]],
        ),
        (
            r#"WITH t AS (SELECT 1 AS "array", 2 AS "ARRAY") SELECT "ARRAY", "array" FROM t"#,
            vec![vec![I8(2), I8(1)]],
        ),
        (
            r#"WITH t AS (SELECT 1 AS "array", 2 AS "ARRAY") SELECT t."array", t."ARRAY" FROM t"#,
            vec![vec![I8(1), I8(2)]],
        ),
        (
            "WITH t AS (SELECT 1 AS Foo) SELECT FOO, foo FROM t",
            vec![vec![I8(1), I8(1)]],
        ),
        (
            r#"WITH t AS (SELECT 1 AS "array", 2 AS "ARRAY", 3 AS c2, 4 AS c3, 5 AS c4, 6 AS c5, 7 AS c6, 8 AS c7, 9 AS c8, 10 AS c9, 11 AS c10, 12 AS c11, 13 AS c12, 14 AS c13, 15 AS c14, 16 AS c15) SELECT "array", "ARRAY", "ARRAY", "array", c15 FROM t"#,
            vec![vec![I8(1), I8(2), I8(2), I8(1), I8(16)]],
        ),
        (
            r#"WITH t AS (SELECT 1 AS "array", 2 AS "ARRAY", 3 AS c2, 4 AS c3, 5 AS c4, 6 AS c5, 7 AS c6, 8 AS c7, 9 AS c8, 10 AS c9, 11 AS c10, 12 AS c11, 13 AS c12, 14 AS c13, 15 AS c14, 16 AS c15) SELECT t."array", t."ARRAY", t."ARRAY", t."array", t.c15 FROM t"#,
            vec![vec![I8(1), I8(2), I8(2), I8(1), I8(16)]],
        ),
    ] {
        assert_eq!(h.rows(&s, sql).await, want, "{sql}");
    }
    for sql in [
        r#"WITH t AS (SELECT 1 AS "array") SELECT "ARRAY" FROM t"#,
        r#"WITH t AS (SELECT 1 AS "array") SELECT t."ARRAY" FROM t"#,
        r#"WITH t AS (SELECT 1 AS "array", 2 AS c1, 3 AS c2, 4 AS c3, 5 AS c4, 6 AS c5, 7 AS c6, 8 AS c7, 9 AS c8, 10 AS c9, 11 AS c10, 12 AS c11, 13 AS c12, 14 AS c13, 15 AS c14, 16 AS c15) SELECT c1, c2, "ARRAY" FROM t"#,
    ] {
        h.assert_err_state(&s, sql, RdbErrorCode::UndefinedColumn, "42703")
            .await;
    }

    // UUID casts validate paired braces and single hyphens between 4-hex-digit groups.
    let want_u = RdbValue::Uuid([
        0xa0, 0xee, 0xbc, 0x99, 0x9c, 0x0b, 0x4e, 0xf8, 0xbb, 0x6d, 0x6b, 0xb9, 0xbd, 0x38, 0x0a,
        0x11,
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
        ("numeric", "'2'", "integer", Ok(I4(2))),
        ("numeric", "'1'", "integer", Ok(I4(1))),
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

    // Quoted extension names preserve case across CREATE, WITH SCHEMA, duplicate checks, and DROP.
    let ext_q = "SELECT extname FROM pg_extension ORDER BY extname";
    for (sql, want_err, want_ext) in [
        (r#"CREATE EXTENSION "VECTOR""#, Some("0A000"), &[][..]),
        (
            r#"CREATE EXTENSION "VECTOR" WITH SCHEMA public"#,
            Some("0A000"),
            &[],
        ),
        ("CREATE EXTENSION VECTOR", None, &["vector"]),
        ("CREATE EXTENSION vector", Some("42710"), &["vector"]),
        (r#"CREATE EXTENSION "vector""#, Some("42710"), &["vector"]),
        ("CREATE EXTENSION IF NOT EXISTS VECTOR", None, &["vector"]),
        (r#"DROP EXTENSION IF EXISTS "VECTOR""#, None, &["vector"]),
        (r#"DROP EXTENSION "VECTOR""#, Some("42704"), &["vector"]),
        (r#"DROP EXTENSION "vector""#, None, &[]),
        (r#"CREATE EXTENSION "vector""#, None, &["vector"]),
        ("DROP EXTENSION VECTOR", None, &[]),
        (r#"DROP EXTENSION IF EXISTS "vector""#, None, &[]),
    ] {
        match want_err {
            None => _ = h.exec(&s, sql).await,
            Some(state) => assert_eq!(h.err(&s, sql).await.sqlstate(), state, "{sql}"),
        }
        let want: Vec<_> = want_ext.iter().map(|n| vec![t(n)]).collect();
        assert_eq!(row_values(h.exec(&s, ext_q).await), want, "{sql}");
    }
    let e = h
        .err(&s, r#"CREATE EXTENSION "VECTOR" WITH SCHEMA missing"#)
        .await;
    assert_eq!(e.message, r#"extension "VECTOR" is not available"#);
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

    // Exact NUMERIC arithmetic, SUM/AVG (both orders), mixed int/decimal, scale cancellation, division, DISTINCT/NULL, and bounds.
    h.exec(&s, "CREATE TABLE np (grp TEXT, v NUMERIC)").await;
    h.exec(&s, "INSERT INTO np VALUES ('a', '9007199254740993'), ('a', '-9007199254740992'), ('a', NULL), ('a', '-9007199254740992.00'), ('b', '-9007199254740992'), ('b', '9007199254740993'), ('b', NULL), ('c', '9007199254740993'), ('c', '-9007199254740992')").await;
    let (q1, q3, q2) = (
        "0.33333333333333333333",
        "0.11111111111111111111",
        "0.66666666666666666667",
    );
    let half = "0.50000000000000000000";
    for (sql, want) in [
        (
            "SELECT '9007199254740993'::numeric - '9007199254740992'::numeric",
            vec![n("1")],
        ),
        (
            "SELECT 9007199254740993 - '9007199254740992'::numeric",
            vec![n("1")],
        ),
        (
            "SELECT '1.5'::numeric * 2, '10.5'::numeric % 3, '1.5'::numeric - '1.50'::numeric",
            vec![n("3.0"), n("1.5"), n("0.00")],
        ),
        (
            "SELECT '1e20'::numeric + '0.001'::numeric - '1e20'::numeric",
            vec![n("0.001")],
        ),
        (
            "SELECT '1'::numeric / '3'::numeric, ('1'::numeric / '3'::numeric) / '3'::numeric, '2'::numeric / '3'::numeric",
            vec![n(q1), n(q3), n(q2)],
        ),
        (
            "SELECT '1'::numeric + 0.5::float8",
            vec![RdbValue::Float8(1.5)],
        ),
        (
            "SELECT '5e-324'::numeric * 1::float8, 1::float8 * '5e-324'::numeric, '-0.0'::numeric * 1::float8, '1'::numeric * '-0.0'::float8, 'Infinity'::float8 + '1'::numeric, '-Infinity'::float8 * '2'::numeric, 'NaN'::float8 + '1'::numeric, '1'::numeric / 'Infinity'::float8, '1e400'::numeric * NULL::float8, NULL::float8 * '1e-400'::numeric, '1e400'::numeric > 1::float8",
            vec![
                RdbValue::Float8(5e-324),
                RdbValue::Float8(5e-324),
                RdbValue::Float8(-0.0),
                RdbValue::Float8(-0.0),
                RdbValue::Float8(f64::INFINITY),
                RdbValue::Float8(f64::NEG_INFINITY),
                RdbValue::Float8(f64::NAN),
                RdbValue::Float8(0.0),
                Null,
                Null,
                RdbValue::Bool(true),
            ],
        ),
        (
            "SELECT 'Infinity'::float8 + 1::float8, '-Infinity'::float8 * 2::float8, 'NaN'::float8 + 1::float8, 1::float8 / 'Infinity'::float8",
            [f64::INFINITY, f64::NEG_INFINITY, f64::NAN, 0.0]
                .map(RdbValue::Float8)
                .to_vec(),
        ),
        (
            "SELECT 1::float8 - 1::float8, 1::float8 + (-1)::float8, 0::float8 * '1e-300'::float8, 0::float8 / '1e50'::float8, '-0.0'::float8 * 1::float8, '1e-308'::float8 / 10::float8, 4::float8 % 2::float8, '5.5'::float8 % 2::float8",
            [0.0, 0.0, 0.0, 0.0, -0.0, 1e-308 / 10.0, 0.0, 1.5]
                .map(RdbValue::Float8)
                .to_vec(),
        ),
        (
            "SELECT SUM(v), AVG(v) FROM np WHERE grp = 'b'",
            vec![n("1"), n(half)],
        ),
        (
            "SELECT SUM(v), AVG(v) FROM np WHERE grp = 'c'",
            vec![n("1"), n(half)],
        ),
        (
            "SELECT SUM(DISTINCT v), AVG(DISTINCT v) FROM np WHERE grp = 'a'",
            vec![n("1"), n(half)],
        ),
        (
            "SELECT SUM(v), AVG(v) FROM np WHERE grp = 'z'",
            vec![Null, Null],
        ),
        (
            r#"SELECT LOWER('Ab'), "lower"('Ab'), pg_catalog.lower('Ab')"#,
            vec![t("ab"), t("ab"), t("ab")],
        ),
        (
            "SELECT lower('ab'), upper('AB'), lower(trim(' ab ')), upper(trim(' AB ')), lower(123), upper('\\xab'::bytea), lower(NULL), upper(NULL)",
            vec![
                t("ab"),
                t("AB"),
                t("ab"),
                t("AB"),
                t("123"),
                t("\\XAB"),
                Null,
                Null,
            ],
        ),
        (
            "SELECT trim(' \tx\t '), btrim(' \tx\t '), pg_catalog.trim(' \tx\t '), pg_catalog.btrim(' \tx\t ')",
            vec![t("\tx\t"), t("\tx\t"), t("\tx\t"), t("\tx\t")],
        ),
        (
            "SELECT trim(' \n x y \n '), btrim(' \n x y \n '), trim(' \u{00a0}x\u{00a0} '), btrim(' \u{00a0}x\u{00a0} ')",
            vec![
                t("\n x y \n"),
                t("\n x y \n"),
                t("\u{00a0}x\u{00a0}"),
                t("\u{00a0}x\u{00a0}"),
            ],
        ),
        (
            "SELECT trim('   '), btrim('   '), trim(NULL), btrim(NULL)",
            vec![t(""), t(""), Null, Null],
        ),
        (
            r#"SELECT LoWeR('Ab'), "lower"('Ab'), COUNT(*) FROM np GROUP BY lower('Ab') HAVING LoWeR('Ab') = 'ab' ORDER BY "lower"('Ab')"#,
            vec![t("ab"), t("ab"), I8(9)],
        ),
        (
            r#"SELECT PG_CATALOG.LoWeR('Ab'), "pg_catalog"."lower"('Ab'), COUNT(*) FROM np GROUP BY pg_catalog.lower('Ab') HAVING PG_CATALOG.LoWeR('Ab') = 'ab' ORDER BY "pg_catalog"."lower"('Ab')"#,
            vec![t("ab"), t("ab"), I8(9)],
        ),
        (
            r#"SELECT SuM(v), "sum"(v), CoUnT(*), "count"(*), "sum"(DISTINCT v) FROM np WHERE grp = 'b'"#,
            vec![n("1"), n("1"), I8(3), I8(3), n("1")],
        ),
        (
            r#"SELECT CoUnT(*), "count"(*) FROM np WHERE grp = 'z'"#,
            vec![I8(0), I8(0)],
        ),
    ] {
        let res = h.exec(&s, sql).await;
        assert_eq!(res.rows[0].values, want, "{sql}");
        for (c, v) in res.columns.iter().zip(&want) {
            if !v.is_null() {
                let ty = v.inferred_type();
                assert_eq!((&c.col_type, c.type_oid), (&ty, ty.pg_type_oid()), "{sql}");
            }
        }
    }
    for (sql, code) in [
        ("SELECT '1'::numeric / '0'::numeric", "22012"),
        ("SELECT '1'::numeric % '0.0'::numeric", "22012"),
        ("SELECT '1e1000000'::numeric + '1'::numeric", "22003"),
        ("SELECT '1e-20000'::numeric + '0'::numeric", "22003"),
        ("SELECT '1e308'::float8 * '10'::float8", "22003"),
        ("SELECT '1e-300'::float8 * '1e-50'::float8", "22003"),
        ("SELECT '1e-300'::float8 / '1e50'::float8", "22003"),
        ("SELECT '1e308'::float8 + '1e308'::float8", "22003"),
        ("SELECT '-1e308'::float8 - '1e308'::float8", "22003"),
        ("SELECT '1e308'::float8 / '0.1'::float8", "22003"),
        ("SELECT '1e308'::float8 / 0::float8", "22012"),
        ("SELECT 1::float8 % 0::float8", "22012"),
        ("SELECT '1e400'::numeric * 1::float8", "22003"),
        ("SELECT 1::float8 * '1e400'::numeric", "22003"),
        ("SELECT '1e-400'::numeric * 1::float8", "22003"),
        ("SELECT 1::float8 * '1e-400'::numeric", "22003"),
        ("SELECT 1::float8 / '1e-400'::numeric", "22003"),
        ("SELECT '1e-400'::numeric / 1::float8", "22003"),
        ("SELECT 1::float8 / '0'::numeric", "22012"),
        ("SELECT 1::float8 % '0.0'::numeric", "22012"),
        (r#"SELECT "LOWER"('Ab')"#, "42883"),
        (r#"SELECT "PG_CATALOG".lower('Ab')"#, "42883"),
        (
            r#"SELECT COUNT(*) FROM np GROUP BY lower('Ab') HAVING "LOWER"('Ab') = 'ab'"#,
            "42883",
        ),
        (
            r#"SELECT "LOWER"('Ab'), COUNT(*) FROM np GROUP BY lower('Ab')"#,
            "42883",
        ),
        (
            r#"SELECT COUNT(*) FROM np GROUP BY lower('Ab') ORDER BY "LOWER"('Ab')"#,
            "42883",
        ),
        (
            r#"SELECT COUNT(*) FROM np GROUP BY pg_catalog.lower('Ab') HAVING "PG_CATALOG".lower('Ab') = 'ab'"#,
            "42883",
        ),
        (
            r#"SELECT "PG_CATALOG".lower('Ab'), COUNT(*) FROM np GROUP BY pg_catalog.lower('Ab')"#,
            "42883",
        ),
        (
            r#"SELECT COUNT(*) FROM np GROUP BY pg_catalog.lower('Ab') ORDER BY "PG_CATALOG".lower('Ab')"#,
            "42883",
        ),
        (r#"SELECT "AWS_COMMONS".create_sqs_queue_arn('q')"#, "42883"),
        (r#"SELECT aws_commons."CREATE_SQS_QUEUE_ARN"('q')"#, "42883"),
        (r#"SELECT "AWS_SQS".send_message('q', 'b')"#, "42883"),
        (r#"SELECT aws_sqs."SEND_MESSAGE"('q', 'b')"#, "42883"),
        (r#"SELECT "SUM"(1)"#, "42883"),
        (r#"SELECT "SUM"(v) FROM np"#, "42883"),
        (r#"SELECT "Count"(*) FROM np"#, "42883"),
        (r#"SELECT "SUM"(DISTINCT v) FROM np"#, "42883"),
        (r#"SELECT "SUM"(*) FROM np"#, "42883"),
        (
            r#"ALTER TABLE np ADD COLUMN bad_fn TEXT DEFAULT "LOWER"('Ab')"#,
            "0A000",
        ),
    ] {
        assert_eq!(h.err(&s, sql).await.sqlstate(), code, "{sql}");
    }
    let bad_ty = h
        .exec(&s, r#"SELECT "LENGTH"('Ab') FROM np WHERE FALSE"#)
        .await;
    assert_eq!(
        bad_ty.columns[0].col_type,
        contracts::rdb::RdbColumnType::Text
    );
    assert!(
        h.rows(
            &s,
            r#"SELECT COUNT(*) FROM np WHERE FALSE GROUP BY lower('Ab') HAVING "LOWER"('Ab') = 'ab'"#,
        )
        .await
        .is_empty()
    );
    let mut ro = s.clone();
    ro.read_only = true;
    for (sql, code) in [
        ("SELECT nextval('s')", "25006"),
        (r#"SELECT "NEXTVAL"('s')"#, "42883"),
        (r#"SELECT "PG_CATALOG".nextval('s')"#, "42883"),
    ] {
        assert_eq!(h.err(&ro, sql).await.sqlstate(), code, "{sql}");
    }

    // Nested aggregates stay rejected with the existing UndefinedFunction diagnostic.
    let e = h.err(&s, "SELECT SUM(COUNT(*)) FROM orders").await;
    assert_eq!(e.code, RdbErrorCode::UndefinedFunction);
    assert_eq!(e.message, "function count() does not exist");

    // Borrowed unchanged ASCII, changed ASCII, Unicode expansion/context, and NULL over ordered rows.
    let (p64, q64, p63) = ("a".repeat(64), "A".repeat(64), "a".repeat(63));
    h.exec_all(&s, &[
        "CREATE TABLE case_t (id INT PRIMARY KEY, v TEXT)",
        &format!("INSERT INTO case_t VALUES (1,'abc'),(2,'AbC'),(3,'{p64}Z'),(4,'{q64}z'),(5,'{p64}Σ'),(6,'{p63}Z'),(7,'straße'),(8,'İ'),(9,NULL)"),
    ]).await;
    assert_eq!(
        h.rows(&s, "SELECT id, lower(v), upper(v), octet_length(lower(v)), octet_length(upper(v)) FROM case_t ORDER BY id").await,
        vec![
            vec![I4(1), t("abc"), t("ABC"), I4(3), I4(3)],
            vec![I4(2), t("abc"), t("ABC"), I4(3), I4(3)],
            vec![I4(3), t(&format!("{p64}z")), t(&format!("{q64}Z")), I4(65), I4(65)],
            vec![I4(4), t(&format!("{p64}z")), t(&format!("{q64}Z")), I4(65), I4(65)],
            vec![I4(5), t(&format!("{p64}ς")), t(&format!("{q64}Σ")), I4(66), I4(66)],
            vec![I4(6), t(&format!("{p63}z")), t(&format!("{}Z", "A".repeat(63))), I4(64), I4(64)],
            vec![I4(7), t("straße"), t("STRASSE"), I4(7), I4(7)],
            vec![I4(8), t("i\u{0307}"), t("İ"), I4(3), I4(2)],
            vec![I4(9), Null, Null, Null, Null],
        ]
    );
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

    // Ungrouped SELECT/HAVING references fail with 42803 regardless of row cardinality.
    let (ge, gs) = (RdbErrorCode::GroupingError, "42803");
    assert_eq!(
        (ge.sqlstate(), RdbErrorCode::from_sqlstate(gs)),
        (gs, Some(ge))
    );
    for sql in [
        "SELECT grp, amount, COUNT(*) FROM orders GROUP BY grp",
        "SELECT *, COUNT(*) FROM orders GROUP BY grp",
        "SELECT grp, COALESCE(SUM(amount), amount) FROM orders GROUP BY grp",
        "SELECT grp, COUNT(*) FROM orders GROUP BY grp HAVING amount > 10",
        "SELECT a.grp, b.grp, COUNT(*) FROM orders a JOIN orders b ON a.id = b.id GROUP BY a.grp",
        "SELECT amount, COUNT(*) FROM orders WHERE FALSE",
        "SELECT COUNT(*) FROM orders WHERE FALSE HAVING amount > 10",
    ] {
        h.assert_err_state(&s, sql, ge, gs).await;
    }
    let c3 = |a, b, c| vec![vec![I8(a), I8(1)], vec![I8(b), I8(1)], vec![I8(c), I8(1)]];
    let q_qual = "SELECT orders.grp, SUM(amount) FROM orders GROUP BY grp HAVING orders.grp = 'b'";
    let q_expr = "SELECT amount + 1, COUNT(*) FROM orders GROUP BY amount + 1 ORDER BY 1";
    let q_sub = "SELECT (amount + 1) * 2, COUNT(*) FROM orders GROUP BY amount + 1 ORDER BY 1";
    for (sql, want) in [
        (q_qual, vec![vec![t("b"), I8(50)]]),
        (q_expr, c3(11, 21, 31)),
        (q_sub, c3(22, 42, 62)),
        ("SELECT COUNT(*) FROM orders WHERE FALSE", vec![vec![I8(0)]]),
        (
            "SELECT 'x', COUNT(*) FROM orders WHERE FALSE",
            vec![vec![t("x"), I8(0)]],
        ),
    ] {
        assert_eq!(h.rows(&s, sql).await, want, "{sql}");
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
        (
            "SELECT SUM(COUNT(*)) FROM orders WHERE FALSE",
            RdbErrorCode::UndefinedFunction,
            "function count() does not exist",
        ),
        (
            "SELECT SUM(AVG(amount) + COUNT(*)) FROM orders WHERE FALSE GROUP BY id",
            RdbErrorCode::UndefinedFunction,
            "function avg() does not exist",
        ),
        (
            "SELECT COUNT(*) FROM orders WHERE FALSE GROUP BY id HAVING SUM(COUNT(*)) > 0",
            RdbErrorCode::UndefinedFunction,
            "function count() does not exist",
        ),
        (
            "SELECT COUNT(*) FROM orders WHERE FALSE ORDER BY SUM(COUNT(*))",
            RdbErrorCode::UndefinedFunction,
            "function count() does not exist",
        ),
        (
            r#"SELECT COUNT(*) FROM orders WHERE FALSE GROUP BY id ORDER BY COUNT(orders."Amount")"#,
            RdbErrorCode::UndefinedColumn,
            "column \"orders.Amount\" does not exist",
        ),
        (
            "SELECT COUNT(*) AS missing FROM orders WHERE FALSE ORDER BY COUNT(missing)",
            RdbErrorCode::UndefinedColumn,
            "column \"missing\" does not exist",
        ),
    ] {
        let e = h.err(&s, sql).await;
        assert_eq!((e.code, e.message.as_str()), (code, msg), "error: {sql}");
    }
    assert_eq!(
        h.rows(&s, "SELECT COUNT(*), SUM(amount) FROM orders WHERE FALSE")
            .await,
        vec![vec![I8(0), Null]]
    );
    h.exec(&s, "CREATE TABLE empty_orders (id INT, amount INT)")
        .await;
    for (tname, tbl) in [
        ("empty_orders", "empty_orders"),
        ("orders", "orders WHERE FALSE"),
        ("orders", "orders"),
    ] {
        let grp_err = format!(
            r#"column "{tname}.amount" must appear in the GROUP BY clause or be used in an aggregate function"#
        );
        for (q, st, msg) in [
            ("GROUP BY missing", "42703", "missing"),
            ("GROUP BY missing + 1", "42703", "missing"),
            (
                r#"GROUP BY id HAVING COUNT("Amount") > 0"#,
                "42703",
                "Amount",
            ),
            (r#"GROUP BY id ORDER BY COUNT("Amount")"#, "42703", "Amount"),
            ("GROUP BY id HAVING amount > 0", "42803", grp_err.as_str()),
        ] {
            let sql = format!("SELECT COUNT(*) FROM {tbl} {q}");
            let e = h.err(&s, &sql).await;
            let want = if st == "42803" {
                msg.into()
            } else {
                format!(r#"column "{msg}" does not exist"#)
            };
            assert_eq!((e.sqlstate(), e.message), (st, want), "{sql}");
        }
    }
    for sql in [
        "SELECT orders.id, COUNT(orders.amount) FROM orders WHERE FALSE GROUP BY orders.id HAVING COUNT(orders.amount) = 0 ORDER BY COUNT(orders.amount)",
        "SELECT id, COUNT(*) FROM orders WHERE FALSE GROUP BY 1 HAVING COUNT(amount) = 0",
        "SELECT 1 / 0, COUNT(*) FROM orders WHERE FALSE GROUP BY 1 / 0 HAVING COUNT(1 / 0) = 0",
    ] {
        assert!(h.rows(&s, sql).await.is_empty(), "{sql}");
    }
    assert_eq!(
        h.rows(&s, "SELECT COUNT(amount) FROM empty_orders").await,
        vec![vec![I8(0)]]
    );
    assert_eq!(
        h.rows(&s, "SELECT COUNT(orders.amount) FROM orders WHERE FALSE")
            .await,
        vec![vec![I8(0)]]
    );
    assert_eq!(
        h.rows(&s, "SELECT orders.id, COUNT(orders.amount) FROM orders GROUP BY orders.id ORDER BY COUNT(orders.amount), orders.id").await,
        vec![vec![I4(1), I8(1)], vec![I4(2), I8(1)], vec![I4(3), I8(1)]]
    );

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

    // SQL truth tests (IS [NOT] TRUE/FALSE) return non-null booleans and evaluate input once.
    use rdb::sql::ast::{Expr, UnaryOp};
    for q in [
        "CREATE TABLE truth_flags (id INT PRIMARY KEY, flag BOOL)",
        "INSERT INTO truth_flags VALUES (1, TRUE), (2, FALSE), (3, NULL)",
    ] {
        h.exec(&s, q).await;
    }
    for (op, is_false, neg, tv, fv, nv, ids) in [
        ("IS TRUE", false, false, true, false, false, &[1][..]),
        ("IS FALSE", true, false, false, true, false, &[2][..]),
        ("IS NOT TRUE", false, true, false, true, true, &[2, 3][..]),
        ("IS NOT FALSE", true, true, true, false, true, &[1, 3][..]),
    ] {
        let q = format!("SELECT TRUE {op}, FALSE {op}, NULL {op}");
        assert_eq!(h.rows(&s, &q).await, vec![vec![b(tv), b(fv), b(nv)]], "{q}");
        let q = format!("SELECT id, flag {op} FROM truth_flags ORDER BY id");
        let want = vec![vec![I4(1), b(tv)], vec![I4(2), b(fv)], vec![I4(3), b(nv)]];
        assert_eq!(h.rows(&s, &q).await, want, "{q}");
        let q = format!("SELECT id FROM truth_flags WHERE flag {op} ORDER BY id");
        let want: Vec<_> = ids.iter().map(|&i| vec![I4(i)]).collect();
        assert_eq!(h.rows(&s, &q).await, want, "{q}");
        let p = row_values(h.exec_p(&s, &format!("SELECT $1 {op}"), &[Null]).await);
        assert_eq!(p, vec![vec![b(nv)]], "param: {op}");
        assert_eq!(
            h.err(&s, &format!("SELECT 1 {op}")).await.code,
            RdbErrorCode::DatatypeMismatch,
            "{op}"
        );
        let expr = rdb::sql::parse_expr_str(&format!("flag {op}")).unwrap();
        let Expr::Case {
            operand: None,
            when_then,
            else_expr: Some(el),
        } = expr
        else {
            panic!("expected searched CASE for {op}: {expr:?}");
        };
        let inner = match (is_false, when_then.as_slice()) {
            (
                true,
                [
                    (
                        Expr::Unary {
                            op: UnaryOp::Not,
                            expr,
                        },
                        tv_e,
                    ),
                ],
            ) => (expr.as_ref(), tv_e),
            (false, [(e, tv_e)]) => (e, tv_e),
            _ => panic!("unexpected CASE for {op}: {when_then:?}"),
        };
        assert!(
            matches!(inner.0, Expr::Column { name, .. } if name == "flag"),
            "{op}"
        );
        assert!(matches!(inner.1, Expr::Literal(v) if *v == b(!neg)), "{op}");
        assert!(
            matches!(el.as_ref(), Expr::Literal(v) if *v == b(neg)),
            "{op}"
        );
    }
    let ctrl = "SELECT NULL IS NULL, NULL IS NOT NULL, NULL = TRUE, NULL <> TRUE";
    assert_eq!(
        h.rows(&s, ctrl).await,
        vec![vec![b(true), b(false), Null, Null]]
    );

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
async fn materialized_composite_equijoin_covers_dups_resize_outer_and_budget() {
    let (h, s) = (RdbHarness::new(), RdbSessionContext::default());
    for sql in [
        "CREATE TABLE cm_l (id INT, a INT, b INT, c INT)",
        "CREATE TABLE cm_r (rid INT, a INT, b INT, c INT)",
        "INSERT INTO cm_l VALUES (1,1,2,3),(2,1,2,4),(3,1,3,3),(4,NULL,2,3),(5,9,9,9)",
        "INSERT INTO cm_r VALUES (10,1,2,3),(11,1,2,4),(12,1,2,3),(13,1,2,3),(14,1,3,3),(15,NULL,2,3),(16,7,7,7)",
        "CREATE TABLE cm_dl (id INT, a INT, b INT)",
        "CREATE TABLE cm_dr (rid INT, a INT, b INT)",
        "INSERT INTO cm_dl VALUES (1,0,1),(2,4,2),(3,5,3),(4,9,9)",
        "INSERT INTO cm_dr VALUES (100,0,0),(101,0,1),(102,0,2),(103,0,3),(104,1,0),(105,1,1),(106,1,2),(107,1,3),(108,2,0),(109,2,1),(110,2,2),(111,2,3),(112,3,0),(113,3,1),(114,3,2),(115,3,3),(116,4,0),(117,4,1),(118,4,2),(119,4,3),(120,5,0),(121,5,1),(122,5,2),(123,5,3)",
        "CREATE TABLE cm_br (a INT)",
        "INSERT INTO cm_br VALUES (1),(2),(3),(4),(5),(6),(7),(8),(9),(10),(11),(12),(13),(14),(15),(16),(17)",
    ] {
        h.exec(&s, sql).await;
    }
    let got = |r| {
        let f = |v: &RdbValue| match v {
            I4(x) => x.to_string(),
            _ => "N".into(),
        };
        row_values(r)
            .into_iter()
            .map(|v| format!("{}:{}", f(&v[0]), f(&v[1])))
            .collect::<Vec<_>>()
            .join(",")
    };
    let (ab, abc) = ("a=r.a AND l.b=r.b", "a=r.a AND l.b=r.b AND l.c=r.c");
    let run = async |k: &str, on: &str, exp: &str| {
        let q = format!("SELECT l.id, r.rid FROM cm_l l {k} JOIN cm_r r ON l.{on}");
        assert_eq!(got(h.exec(&s, &q).await), exp, "{k} {on}");
    };
    run("INNER", ab, "1:10,1:11,1:12,1:13,2:10,2:11,2:12,2:13,3:14").await;
    run("INNER", abc, "1:10,1:12,1:13,2:11,3:14").await;
    run(
        "LEFT",
        ab,
        "1:10,1:11,1:12,1:13,2:10,2:11,2:12,2:13,3:14,4:N,5:N",
    )
    .await;
    run("RIGHT", abc, "1:10,1:12,1:13,2:11,3:14,N:15,N:16").await;
    let dq = "SELECT l.id, r.rid FROM cm_dl l INNER JOIN cm_dr r ON l.a=r.a AND l.b=r.b";
    assert_eq!(got(h.exec(&s, dq).await), "1:101,2:118,3:123");
    let low = rdb::RdbEngine::open(
        std::sync::Arc::new(rdb::SingleStoreRouter::new(h.store.clone())),
        h.slab.clone(),
        crate::support::new_platform_client(&h.store, &h.slab),
        None,
        rdb::RdbConfig {
            max_query_bytes: 1600,
            ..Default::default()
        },
    )
    .unwrap();
    let q = "SELECT l.id, r.a FROM cm_l l INNER JOIN cm_br r ON l.a=r.a AND l.b=r.a AND l.c=r.a";
    assert_eq!(got(low.execute_statement(&s, q, &[]).await.unwrap()), "5:9");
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
    // Eager ORDER BY column binding rejects missing names before filtering or sort evaluation;
    // valid expressions still defer evaluation until surviving groups are sorted.
    for sql in [
        "SELECT grp FROM t WHERE 1 = 0 ORDER BY missing_col",
        "SELECT grp FROM t GROUP BY grp HAVING 1 = 0 ORDER BY missing_col",
        "SELECT grp FROM t GROUP BY grp ORDER BY 1/0, missing_col",
    ] {
        assert_eq!(h.err(&s, sql).await.sqlstate(), "42703", "{sql}");
    }
    let valid_div = "SELECT grp FROM t GROUP BY grp ORDER BY 1/0, grp";
    h.engine
        .describe_statement(&s, valid_div, &[])
        .await
        .unwrap();
    assert_eq!(h.err(&s, valid_div).await.sqlstate(), "22012");
    assert!(
        h.exec(
            &s,
            "SELECT grp FROM t GROUP BY grp HAVING 1 = 0 ORDER BY 1/0, grp"
        )
        .await
        .rows
        .is_empty()
    );
}

#[tokio::test]
async fn like_and_ilike_treat_pattern_percent_as_wildcard_with_literal_percent_input() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    let mut failures = Vec::new();
    let (bt, bf) = (RdbValue::Bool(true), RdbValue::Bool(false));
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
        // Escaped literals (PostgreSQL default backslash escape).
        ("SELECT 'a%b' LIKE 'a\\%b'", bt.clone()),
        ("SELECT 'a_b' ILIKE 'A\\_B'", bt.clone()),
        ("SELECT 'a\\b' LIKE 'a\\\\b'", bt.clone()),
        ("SELECT 'aXb' LIKE 'a\\%b'", bf.clone()),
        ("SELECT 'aXb' ILIKE 'A\\_B'", bf.clone()),
        ("SELECT 'a\\\\b' LIKE 'a\\\\b'", bf.clone()),
        ("SELECT 'a\\xyz' LIKE 'a\\\\%'", bt.clone()),
        ("SELECT '%x_z%' LIKE '\\%_%\\_%\\%'", bt.clone()),
        ("SELECT 'px_z%' LIKE '\\%_%\\_%\\%'", bf.clone()),
        ("SELECT 'xxa%byy' LIKE '%a\\%b%'", bt.clone()),
        ("SELECT '한%α\\β' LIKE '한\\%α\\\\_'", bt.clone()),
        ("SELECT 'cafÉ%é' ILIKE '%\\%É'", bt.clone()),
        (
            "SELECT 'x0123456789abcdef0123y' LIKE '%0123456789abcdef0123%'",
            bt.clone(),
        ),
        (
            "SELECT 'x0123456789abcdef0120y' LIKE '%0123456789abcdef0123%'",
            bf.clone(),
        ),
        ("SELECT '\\x25'::bytea LIKE '\\x5c25'::bytea", bt.clone()),
        ("SELECT '\\x61'::bytea LIKE '\\x5c25'::bytea", bf),
        ("SELECT 'a\\' LIKE 'a\\\\'", bt.clone()),
        ("SELECT 'A\\' ILIKE 'a\\\\'", bt.clone()),
        ("SELECT '\\x615c'::bytea LIKE '\\x615c5c'::bytea", bt),
        ("SELECT NULL LIKE '\\'", Null),
        ("SELECT '\\' LIKE NULL", Null),
        ("SELECT NULL ILIKE '\\'", Null),
        ("SELECT NULL::bytea LIKE '\\x5c'::bytea", Null),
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
    for sql in [
        "SELECT 'a\\' LIKE 'a\\'",
        "SELECT 'a\\' LIKE '%\\'",
        "SELECT 'A\\' ILIKE 'a\\'",
        "SELECT 'A\\' ILIKE '%\\'",
        "SELECT 'a\\' NOT LIKE 'a\\'",
        "SELECT '\\x615c'::bytea LIKE '\\x615c'::bytea",
        "SELECT '\\x615c'::bytea LIKE '\\x255c'::bytea",
    ] {
        let err = h.err(&s, sql).await;
        assert_eq!(err.code, RdbErrorCode::InvalidEscapeSequence, "{sql}");
        assert_eq!(err.sqlstate(), "22025", "{sql}");
    }
    assert_eq!(
        RdbErrorCode::from_sqlstate("22025"),
        Some(RdbErrorCode::InvalidEscapeSequence)
    );
    let err = h
        .err(&s, "SELECT '\\x00'::bytea ILIKE '\\x00'::bytea")
        .await;
    assert_eq!(err.code, RdbErrorCode::UndefinedFunction);
}
