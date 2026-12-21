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
    let ext_q = "SELECT extname FROM pg_extension ORDER BY extname";
    h.exec(&s, "CREATE EXTENSION vector").await;
    let exts_before = row_values(h.exec(&s, ext_q).await);

    // 3. Rejected DROP INDEX / EXTENSION options preserve catalog entries and uniqueness.
    for sql in [
        "DROP INDEX CONCURRENTLY ix",
        "DROP INDEX CONCURRENTLY IF EXISTS ix",
        "DROP INDEX concurrently ix",
        "DROP INDEX ix CASCADE",
        "DROP INDEX IF EXISTS ix CASCADE",
        "DROP INDEX IF EXISTS missing_ix cascade",
        "DROP INDEX missing_ix CASCADE",
        "DROP EXTENSION vector CASCADE",
        "DROP EXTENSION IF EXISTS vector CASCADE",
        "DROP EXTENSION missing_ext CASCADE",
        "DROP EXTENSION IF EXISTS missing_ext CASCADE",
    ] {
        h.assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
            .await;
    }
    for sql in [
        "DROP INDEX ix CASCADE RESTRICT",
        "DROP EXTENSION vector CASCADE RESTRICT",
    ] {
        h.assert_err_state(&s, sql, RdbErrorCode::SyntaxError, "42601")
            .await;
    }
    assert!(
        h.engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .iter()
            .any(|ix| ix.name == "ix"),
        "rejected DROP INDEX must keep catalog entry"
    );
    assert_eq!(
        row_values(h.exec(&s, ext_q).await),
        exts_before,
        "rejected DROP EXTENSION CASCADE must keep extension catalog unchanged"
    );
    h.assert_err_state(
        &s,
        "INSERT INTO t VALUES (2, 10)",
        RdbErrorCode::UniqueViolation,
        "23505",
    )
    .await;

    // 4. Ordinary / RESTRICT drops succeed and release uniqueness enforcement.
    h.exec(&s, "DROP INDEX ix RESTRICT").await;
    h.exec(&s, "INSERT INTO t VALUES (2, 10)").await;
    h.exec(&s, "CREATE INDEX ix ON t (k)").await;
    h.exec(&s, "DROP INDEX ix").await;
    h.exec(&s, "DROP EXTENSION vector RESTRICT").await;
    assert!(row_values(h.exec(&s, ext_q).await).is_empty());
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
    let items_before = h.table(db_id, "app", "items");
    let items_ix = h.engine.catalog().list_indexes(db_id).unwrap();
    let tables_before = h.engine.catalog().list_tables(db_id).unwrap();
    let shared_before = h.table(db_id, "public", "shared_child");
    let shared_fks_before = shared_before.constraints.len();
    assert_eq!(shared_fks_before, 3);

    // Wrong-case quoted targets miss on both cold (post-reopen) and cached lookups.
    let h = h.reopen();
    let (ut, ns) = (Some("42P01"), Some("3F000"));
    let misses = [
        r#"SELECT * FROM app."ITEMS""#,
        r#"SELECT * FROM "APP".items"#,
        r#"DELETE FROM "APP".items"#,
        r#"DELETE FROM app."ITEMS" RETURNING id"#,
        r#"UPDATE app."ITEMS" SET label = 'x'"#,
        r#"INSERT INTO app."ITEMS" VALUES (3, 'x')"#,
        r#"ALTER TABLE app."ITEMS" ADD COLUMN extra INT"#,
        r#"ALTER TABLE "APP".items ADD COLUMN extra INT"#,
        r#"ALTER TABLE app.items ADD COLUMN p INT REFERENCES "APP".items(id)"#,
        r#"ALTER TABLE app.items ADD COLUMN p INT REFERENCES app."ITEMS"(id)"#,
        r#"CREATE INDEX wrong_ix ON "APP".items(id)"#,
        r#"CREATE INDEX wrong_ix ON app."ITEMS"(id)"#,
        r#"CREATE TABLE app.fk_bad (id INT PRIMARY KEY, p INT REFERENCES app."ITEMS"(id))"#,
        r#"CREATE TABLE app.fk_bad (id INT PRIMARY KEY, p INT REFERENCES "APP".items(id))"#,
        r#"CREATE TABLE app.self_bad (id INT PRIMARY KEY, p INT REFERENCES app."SELF_BAD"(id))"#,
    ];
    let (tdup, odup) = (Some("42P07"), Some("42710"));
    let ine = [
        (r#"CREATE TABLE IF NOT EXISTS app."ITEMS" (id INT)"#, tdup),
        (r#"CREATE TABLE IF NOT EXISTS "APP".items (id INT)"#, tdup),
        (r#"CREATE TABLE IF NOT EXISTS app."items" (id INT)"#, None),
        ("CREATE TABLE IF NOT EXISTS APP.ITEMS (id INT)", None),
        (r#"ALTER TABLE app.items ADD COLUMN "ID" INT"#, odup),
        (
            r#"ALTER TABLE app.items ADD COLUMN IF NOT EXISTS "ID" INT"#,
            odup,
        ),
        (
            r#"ALTER TABLE app.items ADD COLUMN IF NOT EXISTS "id" INT"#,
            None,
        ),
        (
            "ALTER TABLE app.items ADD COLUMN IF NOT EXISTS ID INT",
            None,
        ),
        (
            r#"CREATE INDEX "IDX_ITEMS_LABEL" ON app.items (label)"#,
            odup,
        ),
        (
            r#"CREATE INDEX IF NOT EXISTS "IDX_ITEMS_LABEL" ON app.items (label)"#,
            odup,
        ),
        (
            r#"CREATE INDEX IF NOT EXISTS "idx_items_label" ON app.items (label)"#,
            None,
        ),
        (
            "CREATE INDEX IF NOT EXISTS IDX_ITEMS_LABEL ON app.items (label)",
            None,
        ),
    ];
    for pass in ["cold", "cached"] {
        for (sql, want) in [
            (r#"TRUNCATE app."ITEMS""#, ut),
            (r#"DROP TABLE app."ITEMS""#, ut),
            (r#"DROP TABLE "APP".items"#, ut),
            (r#"DROP TABLE IF EXISTS "APP".items"#, None),
            (r#"DROP TABLE IF EXISTS app."ITEMS""#, None),
            (r#"DROP SCHEMA "APP""#, ns),
            (r#"DROP SCHEMA "APP" RESTRICT"#, ns),
            (r#"DROP SCHEMA "APP" CASCADE"#, ns),
            (r#"DROP SCHEMA IF EXISTS "APP""#, None),
            (r#"DROP SCHEMA IF EXISTS "APP" RESTRICT"#, None),
            (r#"DROP SCHEMA IF EXISTS "APP" CASCADE"#, None),
            (
                r#"CREATE TABLE app."ITEMS" (id INT PRIMARY KEY)"#,
                Some("42P07"),
            ),
        ]
        .into_iter()
        .chain(ine)
        .chain(misses.into_iter().map(|q| (q, ut)))
        {
            let r = h.engine.execute_statement(&s, sql, &[]).await;
            assert_eq!(r.err().map(|e| e.sqlstate()), want, "{pass}: {sql}");
            if sql.starts_with("SELECT ") || sql.contains(" RETURNING ") {
                let d = h.engine.describe_statement(&s, sql, &[]).await;
                assert_eq!(d.err().map(|e| e.sqlstate()), want, "{pass} desc: {sql}");
            }
        }
        let cat = h.engine.catalog();
        assert_eq!(schema_oid(&h, "app").await, Some(oid), "{pass}");
        assert_eq!(h.table(db_id, "app", "items"), items_before, "{pass}");
        assert_eq!(cat.list_indexes(db_id).unwrap(), items_ix, "{pass}");
        assert_eq!(cat.list_tables(db_id).unwrap(), tables_before, "{pass}");
        let sc = h.table(db_id, "public", "shared_child");
        assert_eq!(sc.constraints, shared_before.constraints, "{pass}");
        let rows = h.rows(&s, "SELECT id FROM app.items ORDER BY id").await;
        assert_eq!(rows, vec![vec![I4(1)], vec![I4(2)]], "{pass}");
    }
    let h = h.reopen();
    let cat = h.engine.catalog();
    assert_eq!(h.table(db_id, "app", "items"), items_before);
    assert_eq!(cat.list_indexes(db_id).unwrap(), items_ix);
    assert_eq!(cat.list_tables(db_id).unwrap(), tables_before);
    let stmts = [
        r#"CREATE TABLE app."CaseTbl" (id SERIAL PRIMARY KEY, v INT, p INT REFERENCES "app"."CaseTbl"(id))"#,
        r#"INSERT INTO app."CaseTbl" (v) VALUES (10)"#,
        r#"CREATE INDEX "CaseIx" ON "app"."CaseTbl" (v)"#,
        r#"ALTER TABLE "app"."CaseTbl" ADD COLUMN note TEXT"#,
    ];
    h.exec_all(&s, &stmts).await;
    for q in [
        "SELECT id FROM APP.ITEMS",
        "DELETE FROM APP.ITEMS WHERE id = 999 RETURNING id",
        r#"SELECT id FROM "app"."CaseTbl""#,
    ] {
        assert_eq!(
            h.engine
                .describe_statement(&s, q, &[])
                .await
                .unwrap()
                .columns
                .len(),
            1,
            "{q}"
        );
    }
    for q in [
        "TRUNCATE app.casetbl RESTART IDENTITY",
        "SELECT id FROM app.casetbl",
        "CREATE TABLE app.cfk (id INT PRIMARY KEY, p INT REFERENCES app.casetbl(id))",
    ] {
        assert_eq!(h.err(&s, q).await.sqlstate(), "42P01", "{q}");
    }
    let mixed_ine = [
        ("CREATE TABLE IF NOT EXISTS app.casetbl (id INT)", "42P07"),
        (
            r#"CREATE INDEX IF NOT EXISTS caseix ON app."CaseTbl" (v)"#,
            "42710",
        ),
    ];
    for (sql, want) in mixed_ine {
        assert_eq!(h.err(&s, sql).await.sqlstate(), want, "{sql}");
    }
    let absent = [
        "CREATE TABLE IF NOT EXISTS app.ine_new (id INT PRIMARY KEY)",
        "ALTER TABLE app.ine_new ADD COLUMN IF NOT EXISTS c INT",
        "CREATE INDEX IF NOT EXISTS ine_new_ix ON app.ine_new (c)",
    ];
    h.exec_all(&s, &absent).await;
    assert!(rel_exists(&h, oid, "ine_new", "r").await);
    assert!(rel_exists(&h, oid, "ine_new_ix", "i").await);
    assert!(
        h.table(db_id, "app", "ine_new")
            .columns
            .iter()
            .any(|c| c.name == "c")
    );
    h.exec(&s, "DROP TABLE app.ine_new").await;
    h.exec(&s, "DROP TABLE IF EXISTS app.casetbl").await;
    h.exec(&s, r#"INSERT INTO app."CaseTbl" (v) VALUES (20)"#)
        .await;
    let r = h
        .rows(&s, r#"SELECT id FROM app."CaseTbl" ORDER BY id"#)
        .await;
    assert_eq!(r, vec![vec![I4(1)], vec![I4(2)]]);
    h.exec(&s, r#"TRUNCATE "app"."CaseTbl" RESTART IDENTITY"#)
        .await;
    h.exec(&s, r#"INSERT INTO app."CaseTbl" (v) VALUES (30)"#)
        .await;
    assert_eq!(
        h.rows(&s, r#"SELECT id FROM app."CaseTbl""#).await,
        vec![vec![I4(1)]]
    );
    h.exec(&s, r#"DROP TABLE "app"."CaseTbl""#).await;
    let fold = [
        "CREATE TABLE app.fold_tbl (id INT PRIMARY KEY)",
        "INSERT INTO app.fold_tbl VALUES (1)",
        "TRUNCATE APP.FOLD_TBL",
        "DROP TABLE APP.FOLD_TBL",
        "CREATE SCHEMA fold_s",
        r#"CREATE TABLE "FOLD_S".t (id INT PRIMARY KEY)"#,
    ];
    h.exec_all(&s, &fold).await;
    for sql in [
        "DROP SCHEMA fold_s",
        "DROP SCHEMA fold_s CASCADE",
        "DROP SCHEMA IF EXISTS fold_s",
    ] {
        assert_eq!(h.err(&s, sql).await.sqlstate(), "XX000", "{sql}");
    }
    let cat = h.engine.catalog();
    assert!(schema_oid(&h, "fold_s").await.is_some());
    assert!(cat.get_table(db_id, "FOLD_S", "t").unwrap().is_some());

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

    // 5. Finite float literals survive stored DEFAULT, CHECK, column rename, and table rename.
    let direct = row_values(h.exec(&s, "SELECT 1.0 / 2").await);
    assert_eq!(direct, vec![vec![RdbValue::Float8(0.5)]]);
    h.exec(
        &s,
        "CREATE TABLE fp_def (id INT PRIMARY KEY, v DOUBLE PRECISION DEFAULT 1.0 / 2)",
    )
    .await;
    h.exec(&s, "INSERT INTO fp_def (id) VALUES (1)").await;
    assert_eq!(
        row_values(h.exec(&s, "SELECT v FROM fp_def WHERE id = 1").await),
        direct
    );
    h.exec(
        &s,
        "CREATE TABLE fp_chk (id INT PRIMARY KEY, note INT, CHECK (id / 2.0 > 0), \
         CHECK (fp_chk.id / 2.0 > 0))",
    )
    .await;
    h.exec(&s, "INSERT INTO fp_chk (id) VALUES (1)").await;
    h.assert_err_state(
        &s,
        "INSERT INTO fp_chk (id) VALUES (0)",
        RdbErrorCode::CheckViolation,
        "23514",
    )
    .await;
    h.exec(&s, "ALTER TABLE fp_chk RENAME COLUMN note TO memo")
        .await;
    h.exec(&s, "ALTER TABLE fp_chk RENAME TO fp_chk_r").await;
    h.exec(&s, "INSERT INTO fp_chk_r (id) VALUES (3)").await;
    h.assert_err_state(
        &s,
        "INSERT INTO fp_chk_r (id) VALUES (0)",
        RdbErrorCode::CheckViolation,
        "23514",
    )
    .await;

    // 6. Exact column identity for ALTER DROP/RENAME sources and both FK sides (#3726).
    let db_id = h.db_id(&s);
    let setup = [
        r#"CREATE TABLE case_p ("ID" INT, tag INT, PRIMARY KEY ("ID", TAG), UNIQUE (tag, "ID"))"#,
        r#"CREATE INDEX idx_case_p_id ON case_p ("ID")"#,
        r#"CREATE TABLE case_c (cid INT PRIMARY KEY, p_id INT, p_tag INT, FOREIGN KEY (p_id, P_TAG) REFERENCES case_p)"#,
        "INSERT INTO case_p VALUES (1, 10)",
        "INSERT INTO case_c VALUES (100, 1, 10)",
    ];
    h.exec_all(&s, &setup).await;
    let (cp0, cc0) = (
        h.table(db_id, "public", "case_p"),
        h.table(db_id, "public", "case_c"),
    );
    let ix = |h: &RdbHarness| {
        h.engine
            .catalog()
            .list_indexes_for_table(db_id, cp0.table_oid)
            .unwrap()
    };
    let cp_ix0 = ix(&h);
    let cp_rows0 = h.rows(&s, r#"SELECT "ID", tag FROM case_p"#).await;
    let cc_rows0 = h.rows(&s, "SELECT cid, p_id, p_tag FROM case_c").await;
    for sql in [
        "ALTER TABLE case_p RENAME COLUMN id TO x",
        r#"ALTER TABLE case_p RENAME COLUMN "TAG" TO x"#,
        "ALTER TABLE case_p DROP COLUMN id",
        r#"ALTER TABLE case_p DROP COLUMN "TAG""#,
        r#"CREATE TABLE bad_fk (x INT, FOREIGN KEY (x) REFERENCES case_p (id))"#,
        r#"CREATE TABLE bad_fk (x INT, FOREIGN KEY (x) REFERENCES case_p ("TAG"))"#,
        r#"CREATE TABLE bad_fk (a INT, b INT, FOREIGN KEY (a, b) REFERENCES case_p (id, tag))"#,
        r#"CREATE TABLE bad_fk (a INT, b INT, FOREIGN KEY (a, b) REFERENCES case_p ("ID", "TAG"))"#,
        r#"CREATE TABLE bad_fk ("X" INT, FOREIGN KEY (x) REFERENCES case_p ("ID"))"#,
        r#"CREATE TABLE bad_fk (x INT, FOREIGN KEY ("X") REFERENCES case_p (tag))"#,
        r#"CREATE TABLE bad_fk (a INT, "B" INT, FOREIGN KEY (a, b) REFERENCES case_p ("ID", tag))"#,
        r#"CREATE TABLE bad_fk ("A" INT, b INT, FOREIGN KEY (a, b) REFERENCES case_p ("ID", tag))"#,
        r#"ALTER TABLE case_c ADD CONSTRAINT fk_bad FOREIGN KEY (p_id, "P_TAG") REFERENCES case_p ("ID", tag)"#,
        r#"ALTER TABLE case_c ADD CONSTRAINT fk_bad FOREIGN KEY (p_id, p_tag) REFERENCES case_p (id, tag)"#,
        "ALTER TABLE case_c ADD COLUMN bad_ref INT REFERENCES case_p (id)",
    ] {
        assert_eq!(h.err(&s, sql).await.sqlstate(), "42703", "{sql}");
    }
    for (want, sql) in [
        ("0A000", r#"ALTER TABLE case_p DROP COLUMN "ID""#),
        ("0A000", "ALTER TABLE case_p DROP COLUMN TAG"),
        ("42710", r#"ALTER TABLE case_p RENAME COLUMN "ID" TO id"#),
        ("42710", r#"ALTER TABLE case_p RENAME COLUMN "ID" TO TAG"#),
        (
            "42710",
            "ALTER TABLE case_p ADD COLUMN IF NOT EXISTS id INT",
        ),
        (
            "42710",
            r#"ALTER TABLE case_p ADD COLUMN IF NOT EXISTS "TAG" INT"#,
        ),
        ("23503", "INSERT INTO case_c VALUES (101, 10, 1)"),
    ] {
        assert_eq!(h.err(&s, sql).await.sqlstate(), want, "{sql}");
    }
    let noops = [
        "ALTER TABLE case_p DROP COLUMN IF EXISTS id",
        r#"ALTER TABLE case_p DROP COLUMN IF EXISTS "TAG""#,
    ];
    h.exec_all(&s, &noops).await;
    assert_eq!(h.table(db_id, "public", "case_p"), cp0);
    assert_eq!(h.table(db_id, "public", "case_c"), cc0);
    assert_eq!(ix(&h), cp_ix0);
    assert_eq!(
        h.rows(&s, r#"SELECT "ID", tag FROM case_p"#).await,
        cp_rows0
    );
    assert_eq!(
        h.rows(&s, "SELECT cid, p_id, p_tag FROM case_c").await,
        cc_rows0
    );
    let rens = [
        r#"ALTER TABLE case_p RENAME COLUMN "ID" TO "NewID""#,
        "ALTER TABLE case_p RENAME COLUMN TAG TO label",
    ];
    h.exec_all(&s, &rens).await;
    let h = h.reopen();
    let ix_cols: Vec<_> = ix(&h).into_iter().map(|i| i.columns).collect();
    assert_eq!(ix_cols, [vec!["label", "NewID"], vec!["NewID"]]);
    let bad_ins = h.err(&s, "INSERT INTO case_c VALUES (102, 1, 99)").await;
    assert_eq!(bad_ins.sqlstate(), "23503");
    h.exec(&s, "INSERT INTO case_c VALUES (102, 1, 10)").await;
    let bad_del = h.err(&s, r#"DELETE FROM case_p WHERE "NewID" = 1"#).await;
    assert_eq!(bad_del.sqlstate(), "23503");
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
            "ALTER TABLE items ADD COLUMN chk_nn INT CHECK (chk_nn IS NOT NULL)",
            RdbErrorCode::CheckViolation,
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
            "ALTER TABLE items ADD COLUMN probe INT DEFAULT 7 CHECK (\"PROBE\" > 0)",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN probe INT DEFAULT 7 CHECK (COALESCE(1, \"PROBE\") > 0)",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN \"Probe\" INT DEFAULT 7 CHECK (probe > 0)",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN dup_u INT NOT NULL DEFAULT 7 UNIQUE",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN q_case TEXT DEFAULT \"PG_CATALOG\".upper('ok')",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN q_chk TEXT DEFAULT 'ok' CHECK (\"PG_CATALOG\".length(q_chk) > 0)",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN q_bad TIMESTAMPTZ DEFAULT pg_catalog.now()",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN q_arg TEXT DEFAULT pg_catalog.upper(now())",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE items ADD COLUMN q_pub TEXT DEFAULT public.upper('ok')",
            RdbErrorCode::FeatureNotSupported,
        ),
    ] {
        let e = h.err(&s, bad_sql).await;
        assert_eq!(e.code, expected_code, "{bad_sql}");
        match expected_code {
            RdbErrorCode::NotNullViolation => assert_eq!(e.sqlstate(), "23502", "{bad_sql}"),
            RdbErrorCode::CheckViolation => assert_eq!(e.sqlstate(), "23514", "{bad_sql}"),
            RdbErrorCode::FeatureNotSupported => assert_eq!(e.sqlstate(), "0A000", "{bad_sql}"),
            _ => {}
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
    h.exec_all(
        &s,
        &[
            "ALTER TABLE empty_t ADD COLUMN fold INT DEFAULT 7 CHECK (COALESCE(NULL, FOLD) > 0)",
            "ALTER TABLE empty_t ADD COLUMN \"MixCol\" INT DEFAULT 7 CHECK (COALESCE(NULL, \"MixCol\") > 0)",
            "ALTER TABLE empty_t ADD COLUMN qlabel TEXT DEFAULT pg_catalog.upper('ok') CHECK (pg_catalog.length(qlabel) >= 2)",
            "ALTER TABLE empty_t ADD COLUMN qfold TEXT DEFAULT PG_CATALOG.UPPER('ok')",
            "INSERT INTO empty_t (id, nn, fold, \"MixCol\") VALUES (3, 7, 1, 2)",
            "INSERT INTO empty_t (id, nn, fold, \"MixCol\", qlabel) VALUES (4, 7, 1, 2, 'abc')",
        ],
    )
    .await;
    assert_eq!(
        h.rows(
            &s,
            "SELECT id, fold, \"MixCol\", qlabel, qfold FROM empty_t ORDER BY id",
        )
        .await,
        vec![
            vec![I4(1), I4(7), I4(7), t("OK"), t("OK")],
            vec![I4(2), I4(7), I4(7), t("OK"), t("OK")],
            vec![I4(3), I4(1), I4(2), t("OK"), t("OK")],
            vec![I4(4), I4(1), I4(2), t("abc"), t("OK")],
        ]
    );
    for sql in [
        "INSERT INTO empty_t (id, nn, fold) VALUES (5, 7, 0)",
        "INSERT INTO empty_t (id, nn, \"MixCol\") VALUES (5, 7, 0)",
        "INSERT INTO empty_t (id, nn, qlabel) VALUES (5, 7, 'x')",
    ] {
        assert_eq!(h.err(&s, sql).await.sqlstate(), "23514", "{sql}");
    }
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
    for (tail, state) in [
        ("bad_nb INT CHECK (bad_nb IS NOT NULL) CHECK (1)", "42804"),
        (
            r#"bad_lc INT CHECK (bad_lc IS NOT NULL) CHECK (false AND "BAD_LC" > 0)"#,
            "0A000",
        ),
        (
            "bad_vol INT CHECK (bad_vol IS NOT NULL) CHECK (true OR now() IS NOT NULL)",
            "0A000",
        ),
    ] {
        let sql = format!("ALTER TABLE empty_t2 ADD COLUMN {tail}");
        assert_eq!(h.err(&s, &sql).await.sqlstate(), state, "{tail}");
    }
    h.exec_all(
        &s,
        &[
            "ALTER TABLE empty_t2 ADD COLUMN x INT CHECK (x IS NOT NULL)",
            "ALTER TABLE empty_t2 ADD COLUMN n INT NOT NULL DEFAULT 7 UNIQUE",
        ],
    )
    .await;
    for bad in [
        "INSERT INTO empty_t2 (id) VALUES (1)",
        "INSERT INTO empty_t2 (id, x) VALUES (1, NULL)",
    ] {
        assert_eq!(h.err(&s, bad).await.sqlstate(), "23514", "{bad}");
    }
    h.exec(&s, "INSERT INTO empty_t2 (id, x) VALUES (1, 10)")
        .await;
    assert_eq!(
        h.exec(&s, "SELECT id, n, x FROM empty_t2").await.rows[0].values,
        vec![I4(1), I4(7), I4(10)]
    );
    assert_eq!(
        h.err(&s, "INSERT INTO empty_t2 (id, n, x) VALUES (2, 7, 10)")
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
    for bad in [
        "INSERT INTO empty_t2 (id) VALUES (2)",
        "INSERT INTO empty_t2 (id, x) VALUES (2, NULL)",
    ] {
        assert_eq!(h.err(&s, bad).await.sqlstate(), "23514", "{bad}");
    }
    assert_eq!(
        h.err(&s, "INSERT INTO empty_t2 (id, n, x) VALUES (2, 7, 10)")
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
    for col in ["nn INT NOT NULL", "chk_nn INT CHECK (chk_nn IS NOT NULL)"] {
        let sql = format!("ALTER TABLE race_a ADD COLUMN {col}");
        h.assert_err_state(&s, &sql, RdbErrorCode::SerializationFailure, "40001")
            .await;
    }
    let race_a_meta = h.table(db_id, "public", "race_a");
    assert!(
        race_a_meta.column_index("nn").is_none() && race_a_meta.column_index("chk_nn").is_none()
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
async fn dangling_comma_create_leaves_no_relation() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    let q = |sql| h.engine.execute_statement_capped(&s, sql, &[], None);
    for bad in [
        r#"SELECT * FROM pg_catalog."PG_TYPE""#,
        r#"SELECT * FROM "INFORMATION_SCHEMA".tables"#,
    ] {
        let e = q(bad).await.unwrap_err();
        assert_eq!(
            (e.code, e.sqlstate()),
            (RdbErrorCode::UndefinedTable, "42P01"),
            "{bad}"
        );
    }
    let pg_type = q("SELECT * FROM PG_CATALOG.PG_TYPE").await.unwrap();
    assert!(!pg_type.rows.is_empty());
    for sql in [
        r#"SELECT * FROM "pg_catalog"."pg_type""#,
        "SELECT * FROM pg_type",
    ] {
        let got = q(sql).await.unwrap();
        assert_eq!(
            (got.columns, got.rows),
            (pg_type.columns.clone(), pg_type.rows.clone()),
            "{sql}"
        );
    }
    assert!(
        q("SELECT * FROM information_schema.tables")
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    for bad in [
        "CREATE TABLE t (id INT,)",
        "CREATE TABLE t (id INT, PRIMARY KEY (id),)",
        "CREATE TABLE bad (id INT GENERATED BY DEFAULT AS IDENTITY DEFAULT 42, v INT)",
        "CREATE TABLE bad (id SERIAL DEFAULT 42, v INT)",
        "CREATE TABLE bad (id INT GENERATED BY DEFAULT AS IDENTITY GENERATED BY DEFAULT AS IDENTITY)",
        "CREATE TABLE bad (id BIGSERIAL GENERATED BY DEFAULT AS IDENTITY)",
    ] {
        let e = q(bad).await.unwrap_err();
        assert_eq!((e.code, e.sqlstate()), (RdbErrorCode::SyntaxError, "42601"));
    }
    let e = q("CREATE TABLE bad (id TEXT GENERATED BY DEFAULT AS IDENTITY)")
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, e.sqlstate()),
        (RdbErrorCode::DatatypeMismatch, "42804")
    );
    assert_eq!(
        q("SELECT * FROM bad").await.unwrap_err().sqlstate(),
        "42P01"
    );
    q("CREATE TABLE t (id INT PRIMARY KEY)").await.unwrap();
    for bad in [
        "ALTER TABLE t ADD COLUMN bad INT DEFAULT 42 GENERATED BY DEFAULT AS IDENTITY",
        "ALTER TABLE t ADD COLUMN bad SMALLSERIAL DEFAULT 42",
    ] {
        let e = q(bad).await.unwrap_err();
        assert_eq!((e.code, e.sqlstate()), (RdbErrorCode::SyntaxError, "42601"));
    }
    let e = q("ALTER TABLE t ADD COLUMN bad TEXT GENERATED BY DEFAULT AS IDENTITY")
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, e.sqlstate()),
        (RdbErrorCode::DatatypeMismatch, "42804")
    );
    assert_eq!(
        q("SELECT bad FROM t").await.unwrap_err().sqlstate(),
        "42703"
    );
    for sql in [
        "ALTER TABLE t ADD COLUMN d INT DEFAULT 42",
        "INSERT INTO t (id) VALUES (1)",
        "CREATE TABLE g (id INT GENERATED BY DEFAULT AS IDENTITY, v INT DEFAULT 7)",
        "INSERT INTO g (id) VALUES (99)",
        "INSERT INTO g (v) VALUES (10)",
        "CREATE TABLE sr (id SERIAL, v INT)",
        "INSERT INTO sr (v) VALUES (5)",
    ] {
        q(sql).await.unwrap();
    }
    let g = q("SELECT id, v FROM g ORDER BY id").await.unwrap().rows;
    assert_eq!(
        (
            q("SELECT id, d FROM t").await.unwrap().rows[0]
                .values
                .as_slice(),
            g[0].values.as_slice(),
            g[1].values.as_slice(),
            q("SELECT id, v FROM sr").await.unwrap().rows[0]
                .values
                .as_slice(),
        ),
        (
            [I4(1), I4(42)].as_slice(),
            [I4(1), I4(10)].as_slice(),
            [I4(99), I4(7)].as_slice(),
            [I4(1), I4(5)].as_slice(),
        )
    );
    let syn = (RdbErrorCode::SyntaxError, "42601");
    q("CREATE TABLE p (id INT PRIMARY KEY)").await.unwrap();
    q("INSERT INTO p VALUES (1)").await.unwrap();
    for bad in [
        "CREATE TABLE bad_k (id INT, PRIMARY KEY ())",
        "CREATE TABLE bad_k (id INT, UNIQUE ())",
        "CREATE TABLE bad_k (id INT, FOREIGN KEY () REFERENCES p (id))",
        "CREATE TABLE bad_k (id INT REFERENCES p (/* empty */))",
    ] {
        let e = q(bad).await.unwrap_err();
        assert_eq!((e.code, e.sqlstate()), syn, "{bad}");
    }
    let ok = "CREATE TABLE bad_k (id INT PRIMARY KEY, v INT UNIQUE, pid INT REFERENCES p)";
    q(ok).await.unwrap();
    q("INSERT INTO bad_k VALUES (10, 20, 1)").await.unwrap();
    let cons = q("SELECT * FROM pg_catalog.pg_constraint")
        .await
        .unwrap()
        .rows;
    let idxs = q("SELECT * FROM pg_catalog.pg_index").await.unwrap().rows;
    for bad in [
        "ALTER TABLE bad_k ADD CONSTRAINT c PRIMARY KEY ()",
        "ALTER TABLE bad_k ADD CONSTRAINT c UNIQUE (/* empty */)",
        "ALTER TABLE bad_k ADD CONSTRAINT c FOREIGN KEY () REFERENCES p (id)",
        "ALTER TABLE bad_k ADD COLUMN x INT REFERENCES p (/* empty */)",
    ] {
        let e = q(bad).await.unwrap_err();
        assert_eq!((e.code, e.sqlstate()), syn, "{bad}");
    }
    for (sql, want) in [
        ("SELECT * FROM pg_catalog.pg_constraint", cons),
        ("SELECT * FROM pg_catalog.pg_index", idxs),
    ] {
        assert_eq!(q(sql).await.unwrap().rows, want, "{sql}");
    }
    let row = q("SELECT id, v, pid FROM bad_k").await.unwrap().rows;
    assert_eq!(row[0].values.as_slice(), [I4(10), I4(20), I4(1)]);
    for (sql, state) in [
        ("INSERT INTO bad_k VALUES (11, 21, 99)", "23503"),
        ("INSERT INTO bad_k VALUES (10, 22, 1)", "23505"),
        ("INSERT INTO bad_k VALUES (12, 20, 1)", "23505"),
    ] {
        assert_eq!(q(sql).await.unwrap_err().sqlstate(), state, "{sql}");
    }
    q("CREATE TABLE ins_e (id SERIAL PRIMARY KEY, v INT DEFAULT 7)")
        .await
        .unwrap();
    for bad in [
        "INSERT INTO ins_e () VALUES () RETURNING id",
        "INSERT INTO ins_e () VALUES (1)",
        "INSERT INTO ins_e (/* empty */) VALUES (/* empty */)",
        "INSERT INTO ins_e (-- c\n) VALUES (1)",
        "INSERT INTO ins_e VALUES ()",
        "INSERT INTO ins_e VALUES (/* empty */)",
        "INSERT INTO ins_e (v) VALUES (1), ()",
        "INSERT INTO ins_e (v) VALUES (1), (/* empty */)",
        "INSERT INTO no_such () VALUES (1)",
        "INSERT INTO no_such VALUES ()",
        "INSERT INTO no_such (v) VALUES (1), ()",
    ] {
        let e = q(bad).await.unwrap_err();
        assert_eq!((e.code, e.sqlstate()), syn, "{bad}");
    }
    assert!(q("SELECT id, v FROM ins_e").await.unwrap().rows.is_empty());
    let ret = q("INSERT INTO ins_e (v) VALUES (10), (20) RETURNING id, v")
        .await
        .unwrap()
        .rows;
    assert_eq!(
        [ret[0].values.as_slice(), ret[1].values.as_slice()],
        [[I4(1), I4(10)].as_slice(), [I4(2), I4(20)].as_slice()]
    );
    q("INSERT INTO ins_e VALUES (3, 30)").await.unwrap();
    assert_eq!(q("SELECT id FROM ins_e").await.unwrap().rows.len(), 3);
}
