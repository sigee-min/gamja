use super::super::parse_sql;
use crate::catalog::{IndexMethod, VectorOpClass};
use crate::sql::ast::Statement;
use contracts::rdb::RdbErrorCode;

#[test]
fn rejects_concurrently_on_index_ddl() {
    for sql in [
        "CREATE INDEX CONCURRENTLY ix ON t (k)",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix ON t (k)",
        "CREATE UNIQUE INDEX CONCURRENTLY ix ON t (k)",
        "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix ON t (k)",
        "CREATE INDEX concurrently ix ON t (k)",
        "DROP INDEX CONCURRENTLY ix",
        "DROP INDEX CONCURRENTLY IF EXISTS ix",
        "DROP INDEX concurrently ix",
    ] {
        let err = parse_sql(sql).expect_err(sql);
        assert_eq!(
            (err.code, err.sqlstate()),
            (RdbErrorCode::FeatureNotSupported, "0A000"),
            "{sql}"
        );
    }
    assert!(matches!(
        parse_sql("CREATE INDEX ix ON t (k)").unwrap(),
        Statement::CreateIndex { .. }
    ));
    assert!(matches!(
        parse_sql("DROP INDEX ix").unwrap(),
        Statement::DropIndex { .. }
    ));
}

#[test]
fn validates_create_index_direction_and_with_options() {
    let u = (RdbErrorCode::FeatureNotSupported, "0A000");
    let s = (RdbErrorCode::SyntaxError, "42601");
    for (sql, want) in [
        ("CREATE INDEX ix ON t (k DESC)", u),
        (
            "CREATE INDEX ix ON t USING hnsw (emb vector_l2_ops desc)",
            u,
        ),
        ("CREATE INDEX ix ON t (k) WITH (fillfactor = 70)", u),
        ("CREATE INDEX ix ON t (k) WITH", s),
        ("CREATE INDEX ix ON t (k) WITH (fillfactor = 70", s),
        ("CREATE INDEX ix ON t (k) WITH ()", s),
        ("CREATE INDEX ix ON t (k vector_cosine_ops)", u),
        ("CREATE INDEX ix ON t USING BTREE (k vector_l2_ops)", u),
        ("CREATE INDEX ix ON t (k, b vector_ip_ops)", u),
        ("CREATE UNIQUE INDEX ix ON t (k vector_cosine_ops)", u),
        ("CREATE INDEX IF NOT EXISTS ix ON t (k vector_l2_ops)", u),
        (
            "CREATE UNIQUE INDEX IF NOT EXISTS ix ON t USING btree (k, b VECTOR_COSINE_OPS)",
            u,
        ),
        ("CREATE INDEX ix ON t (k vector_cosine_ops", s),
        ("CREATE INDEX ix ON t (k vector_cosine_ops) WITH", s),
        ("CREATE INDEX ix ON t (k unknown_ops)", s),
        (
            r#"CREATE INDEX ix ON t USING hnsw (emb "VECTOR_IP_OPS")"#,
            s,
        ),
        (
            r#"CREATE INDEX ix ON t USING spfresh (emb "Vector_Cosine_Ops")"#,
            s,
        ),
        (r#"CREATE INDEX ix ON t USING hnsw (emb "unknown_ops")"#, s),
        (
            r#"CREATE INDEX ix ON t USING btree (k, b "VECTOR_COSINE_OPS")"#,
            s,
        ),
        (
            r#"CREATE INDEX ix ON t USING btree (k, b "vector_cosine_ops")"#,
            u,
        ),
        ("CREATE EXTENSION vector WITH SCHEMA missing", u),
        (
            "CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA missing",
            u,
        ),
        ("CREATE EXTENSION vector WITH SCHEMA \"PUBLIC\"", u),
        ("CREATE EXTENSION missing_ext WITH SCHEMA missing", u),
        ("CREATE EXTENSION vector WITH", s),
        ("CREATE EXTENSION vector WITH SCHEMA", s),
        ("CREATE EXTENSION vector WITH VERSION '0.7.4'", s),
        ("CREATE DATABASE demo WITH OWNER alice", u),
        ("CREATE DATABASE demo OWNER = \"Alice\"", u),
        ("CREATE DATABASE demo WITH ENCODING 'not_an_encoding'", u),
        ("CREATE DATABASE demo WITH TEMPLATE prod OWNER alice", u),
        ("CREATE DATABASE demo WITH", s),
        ("CREATE DATABASE demo WITH OWNER", s),
        ("CREATE DATABASE demo WITH OWNER =", s),
        ("CREATE DATABASE demo WITH ENCODING", s),
        ("CREATE DATABASE demo WITH ENCODING =", s),
        ("CREATE DATABASE demo WITH TEMPLATE", s),
        ("CREATE DATABASE demo WITH TEMPLATE =", s),
        ("CREATE DATABASE demo TEMPLATE t1 TEMPLATE t2", s),
        ("CREATE DATABASE demo WITH OWNER ENCODING 'UTF8'", s),
        ("DROP SCHEMA demo CASCADE RESTRICT", s),
        ("DROP SCHEMA demo RESTRICT CASCADE", s),
        ("DROP SCHEMA demo CASCADE CASCADE", s),
        ("DROP SCHEMA demo RESTRICT RESTRICT", s),
        ("DROP SCHEMA IF EXISTS demo CASCADE RESTRICT", s),
        ("DROP SCHEMA demo cascade restrict", s),
        ("DROP TABLE demo CASCADE RESTRICT", s),
        ("DROP TABLE demo RESTRICT CASCADE", s),
        ("DROP TABLE demo CASCADE CASCADE", s),
        ("DROP TABLE demo RESTRICT RESTRICT", s),
        ("DROP TABLE IF EXISTS demo CASCADE RESTRICT", s),
        ("CREATE ROLE r PASSWORD 123", s),
        ("ALTER USER r WITH PASSWORD", s),
        ("CREATE ROLE r WITH WITH LOGIN", s),
        ("ALTER ROLE r PASSWORD 'a' extra", s),
        ("CREATE ROLE", s),
        ("ALTER USER", s),
    ] {
        let err = parse_sql(sql).expect_err(sql);
        assert_eq!((err.code, err.sqlstate()), want, "{sql}");
    }
    for (clause, want) in [
        ("ALWAYS AS IDENTITY", u),
        ("AS IDENTITY", s),
        ("BY AS IDENTITY", s),
        ("ALWAYS DEFAULT AS IDENTITY", s),
        ("BY ALWAYS AS IDENTITY", s),
        ("DEFAULT AS IDENTITY", s),
        ("ALWAYS", s),
    ] {
        for ddl in [
            format!("CREATE TABLE t (id INT GENERATED {clause})"),
            format!("ALTER TABLE t ADD COLUMN id INT GENERATED {clause}"),
        ] {
            let err = parse_sql(&ddl).expect_err(&ddl);
            assert_eq!((err.code, err.sqlstate()), want, "{ddl}");
        }
    }
    use crate::sql::ast::AlterTableAction::AddColumn;
    let m = (RdbErrorCode::DatatypeMismatch, "42804");
    const GEN_ID: &str = "GENERATED BY DEFAULT AS IDENTITY";
    for (spec, flags, def) in [
        (format!("INT {GEN_ID}"), (false, true), None),
        (format!("INT2 {GEN_ID}"), (false, true), None),
        (format!("INT4 {GEN_ID}"), (false, true), None),
        (format!("INT8 {GEN_ID}"), (false, true), None),
        (format!("SMALLINT {GEN_ID}"), (false, true), None),
        (format!("INTEGER {GEN_ID}"), (false, true), None),
        (format!("BIGINT {GEN_ID}"), (false, true), None),
        ("SERIAL".into(), (true, false), None),
        ("BIGSERIAL".into(), (true, false), None),
        ("SMALLSERIAL".into(), (true, false), None),
        ("INT[]".into(), (false, false), None),
        ("INT DEFAULT 42".into(), (false, false), Some("42")),
        (format!("INT {GEN_ID} NOT NULL"), (false, true), None),
        (format!("INT NOT NULL {GEN_ID}"), (false, true), None),
        ("SERIAL NOT NULL".into(), (true, false), None),
        ("INT NULL".into(), (false, false), None),
        ("INT DEFAULT 42 NULL".into(), (false, false), Some("42")),
    ] {
        for ddl in [
            format!("CREATE TABLE t (id {spec})"),
            format!("ALTER TABLE t ADD COLUMN id {spec}"),
        ] {
            let c = match parse_sql(&ddl).expect(&ddl) {
                Statement::CreateTable { mut columns, .. } => columns.pop().unwrap(),
                Statement::AlterTable {
                    action: AddColumn { column, .. },
                    ..
                } => column,
                other => panic!("{ddl}: {other:?}"),
            };
            let got = ((c.is_serial, c.is_identity), c.default_sql.as_deref());
            assert_eq!(got, (flags, def), "{ddl}");
            assert_eq!(c.nullable, !(flags.0 || flags.1), "{ddl}");
        }
    }
    for (spec, want) in [
        (format!("INT {GEN_ID} DEFAULT 42"), s),
        (format!("INT DEFAULT 42 {GEN_ID}"), s),
        (format!("INT {GEN_ID} NOT NULL DEFAULT 42"), s),
        (format!("INT {GEN_ID} {GEN_ID}"), s),
        (format!("TEXT {GEN_ID} DEFAULT 42"), s),
        (format!("TEXT {GEN_ID}"), m),
        (format!("NUMERIC {GEN_ID}"), m),
        (format!("INT[] {GEN_ID}"), m),
        ("SERIAL DEFAULT 42".into(), s),
        ("BIGSERIAL DEFAULT 42".into(), s),
        ("SMALLSERIAL DEFAULT 42".into(), s),
        (format!("SERIAL {GEN_ID}"), s),
        (format!("BIGSERIAL {GEN_ID}"), s),
        (format!("SMALLSERIAL {GEN_ID}"), s),
        ("SERIAL GENERATED ALWAYS AS IDENTITY".into(), u),
        ("SMALLSERIAL[]".into(), u),
        ("SERIAL[]".into(), u),
        ("BIGSERIAL[]".into(), u),
        ("SERIAL[] DEFAULT 42".into(), s),
        (format!("SERIAL[] {GEN_ID}"), s),
        ("SERIAL NULL".into(), s),
        ("BIGSERIAL NULL".into(), s),
        ("SMALLSERIAL NULL".into(), s),
        (format!("INT {GEN_ID} NULL"), s),
        (format!("INT NULL {GEN_ID}"), s),
        (format!("INT {GEN_ID} NOT NULL NULL"), s),
        (format!("INT NULL {GEN_ID} NOT NULL"), s),
        ("SERIAL[] NULL".into(), u),
        (format!("TEXT {GEN_ID} NULL"), m),
        ("INT GENERATED ALWAYS AS IDENTITY NULL".into(), u),
        ("INT NULL GENERATED ALWAYS AS IDENTITY".into(), u),
    ] {
        let expect_conflict_msg = spec == "SERIAL NULL"
            || spec == "BIGSERIAL NULL"
            || spec == "SMALLSERIAL NULL"
            || spec == format!("INT {GEN_ID} NULL")
            || spec == format!("INT NULL {GEN_ID}");
        for ddl in [
            format!("CREATE TABLE t (id {spec}, v INT)"),
            format!("ALTER TABLE t ADD COLUMN id {spec}"),
        ] {
            let e = parse_sql(&ddl).expect_err(&ddl);
            assert_eq!((e.code, e.sqlstate()), want, "{ddl}");
            if expect_conflict_msg {
                assert_eq!(
                    e.message, "conflicting NULL/NOT NULL declarations for column \"id\"",
                    "{ddl}"
                );
            }
        }
    }
    for (sql, want_ifne) in [
        ("CREATE EXTENSION vector", false),
        (
            "CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public",
            true,
        ),
        ("CREATE EXTENSION vector WITH SCHEMA PUBLIC", false),
    ] {
        let stmt = parse_sql(sql).expect(sql);
        assert!(
            matches!(&stmt, Statement::CreateExtension { name, if_not_exists } if name == "vector" && *if_not_exists == want_ifne),
            "{sql}: {stmt:?}"
        );
    }
    use IndexMethod::{BTree, Hnsw, Spfresh};
    use VectorOpClass::{Cosine, InnerProduct as Ip, L2};
    for (tail, method, col, op) in [
        ("(k ASC)", BTree, "k", None),
        ("USING btree (k)", BTree, "k", None),
        ("(vector_cosine_ops)", BTree, "vector_cosine_ops", None),
        (r#"("VECTOR_IP_OPS")"#, BTree, "VECTOR_IP_OPS", None),
        ("USING hnsw (emb)", Hnsw, "emb", Some(L2)),
        ("USING hnsw (emb vector_l2_ops)", Hnsw, "emb", Some(L2)),
        ("USING hnsw (emb vector_ip_ops)", Hnsw, "emb", Some(Ip)),
        (r#"USING hnsw (emb "vector_ip_ops")"#, Hnsw, "emb", Some(Ip)),
        ("USING hnsw (emb Vector_L2_Ops)", Hnsw, "emb", Some(L2)),
        (
            r#"USING hnsw ("Emb" "vector_cosine_ops")"#,
            Hnsw,
            "Emb",
            Some(Cosine),
        ),
        ("USING spfresh (emb)", Spfresh, "emb", Some(L2)),
        (
            "USING spfresh (emb vector_cosine_ops)",
            Spfresh,
            "emb",
            Some(Cosine),
        ),
    ] {
        let sql = format!("CREATE INDEX ix ON t {tail}");
        let stmt = parse_sql(&sql).expect(&sql);
        assert!(
            matches!(
                &stmt,
                Statement::CreateIndex {
                    name, if_not_exists: false, unique: false, schema: None,
                    table, method: m, columns, vector_op_class,
                } if name == "ix" && table == "t" && *m == method
                    && *columns == [col] && *vector_op_class == op
            ),
            "{sql}: {stmt:?}"
        );
    }
    for (sql, n, ifne, t) in [
        ("CREATE DATABASE d", "d", false, None),
        (r#"CREATE DATABASE IF NOT EXISTS "D""#, "D", true, None),
        (r#"CREATE DATABASE "D" TEMPLATE "P""#, "D", false, Some("P")),
        ("CREATE DATABASE d WITH TEMPLATE = p", "d", false, Some("p")),
    ] {
        let stmt = parse_sql(sql).expect(sql);
        assert!(
            matches!(
                &stmt,
                Statement::CreateDatabase { name, if_not_exists, template }
                    if name == n && *if_not_exists == ifne && template.as_deref() == t
            ),
            "{sql}: {stmt:?}"
        );
    }
    for (sql, want_ie, want_c) in [
        ("DROP SCHEMA demo", false, false),
        ("DROP SCHEMA demo RESTRICT", false, false),
        ("DROP SCHEMA demo CASCADE", false, true),
        ("DROP SCHEMA IF EXISTS demo CASCADE", true, true),
        ("DROP TABLE demo", false, false),
        ("DROP TABLE demo RESTRICT", false, false),
        ("DROP TABLE demo CASCADE", false, true),
    ] {
        let stmt = parse_sql(sql).expect(sql);
        assert!(
            matches!(
                &stmt,
                Statement::DropSchema { name, if_exists, cascade }
                    | Statement::DropTable { name, if_exists, cascade, .. }
                    if name == "demo" && *if_exists == want_ie && *cascade == want_c
            ),
            "{sql}: {stmt:?}"
        );
    }
    let s = (RdbErrorCode::SyntaxError, "42601");
    for sql in [
        "CREATE TABLE t (a INT DEFAULT (1 + 2",
        "CREATE TABLE t (a INT CHECK (a > 0",
        "CREATE TABLE t (a INT CHECK ())",
        "CREATE TABLE t (a INT, CONSTRAINT c CHECK ( ))",
        "CREATE TABLE t (a INT DEFAULT CHECK (a > 0))",
        "CREATE TABLE t (a INT DEFAULT NOT NULL)",
        "CREATE TABLE t (a INT DEFAULT NOT)",
        "CREATE TABLE t (a INT DEFAULT CASE WHEN TRUE THEN NULL ELSE 7)",
        "ALTER TABLE t ADD COLUMN a INT DEFAULT NOT",
        "ALTER TABLE t ADD COLUMN a INT DEFAULT 1 DEFAULT 2",
        "CREATE TABLE t (a INT DEFAULT 1 NOT NULL DEFAULT 2)",
        "CREATE TABLE t (id INT,)",
        "CREATE TABLE t (id INT, PRIMARY KEY (id),)",
        "CREATE TABLE t (id INT, PRIMARY KEY ())",
        "CREATE TABLE t (id INT, PRIMARY KEY (/* empty */))",
        "CREATE TABLE t (id INT, CONSTRAINT c UNIQUE ())",
        "CREATE TABLE t (id INT, FOREIGN KEY () REFERENCES p (id))",
        "CREATE TABLE t (id INT, FOREIGN KEY (id) REFERENCES p (/* empty */))",
        "CREATE TABLE t (id INT REFERENCES p ())",
        "ALTER TABLE t ADD CONSTRAINT c PRIMARY KEY ()",
        "ALTER TABLE t ADD CONSTRAINT c UNIQUE (/* empty */)",
        "ALTER TABLE t ADD CONSTRAINT c FOREIGN KEY () REFERENCES p (id)",
        "ALTER TABLE t ADD COLUMN pid INT REFERENCES p (/* empty */)",
        r#"CREATE TABLE "" (a INT)"#,
        r#"CREATE TABLE ""."t" (a INT)"#,
        r#"CREATE TABLE t ("" INT)"#,
        r#"COPY "" FROM STDIN"#,
        r#"COPY t ("") FROM STDIN"#,
        r#"COPY ""."ok" TO STDOUT"#,
    ] {
        let err = parse_sql(sql).expect_err(sql);
        assert_eq!((err.code, err.sqlstate()), s, "{sql}");
    }
    for (spec, want_sql, want_nullable) in [
        (
            "INT DEFAULT CASE WHEN TRUE THEN NULL ELSE 7 END",
            "CASE WHEN TRUE THEN NULL ELSE 7 END",
            true,
        ),
        (
            "TEXT DEFAULT CASE WHEN TRUE THEN 'NOT NULL' ELSE NULL END NULL",
            "CASE WHEN TRUE THEN 'NOT NULL' ELSE NULL END",
            true,
        ),
        ("BOOL DEFAULT NOT FALSE NOT NULL", "NOT FALSE", false),
        (
            "BOOL DEFAULT TRUE IS NOT NULL NOT NULL",
            "TRUE IS NOT NULL",
            false,
        ),
        (
            "BOOL DEFAULT NULL IS NOT NULL NULL",
            "NULL IS NOT NULL",
            true,
        ),
        ("INT DEFAULT NULL NOT NULL", "NULL", false),
        ("TEXT DEFAULT ''", "''", true),
    ] {
        for ddl in [
            format!("CREATE TABLE t (a {spec})"),
            format!("ALTER TABLE t ADD COLUMN a {spec}"),
        ] {
            let col = match parse_sql(&ddl).expect(&ddl) {
                Statement::CreateTable { columns, .. } => columns.into_iter().next().unwrap(),
                Statement::AlterTable {
                    action: AddColumn { column, .. },
                    ..
                } => column,
                other => panic!("{ddl}: {other:?}"),
            };
            assert_eq!(col.default_sql.as_deref(), Some(want_sql), "{ddl}");
            assert_eq!(col.nullable, want_nullable, "{ddl}");
            super::super::parse_expr_str(want_sql).expect(want_sql);
        }
    }
    let stmt = super::super::parse_sql_in_schema(
        "CREATE TABLE t (a INT DEFAULT NULL NOT NULL REFERENCES p, b TEXT DEFAULT coalesce(f('a, b)', 1), (2)) CHECK (b != 'x)y'), CONSTRAINT c CHECK ((a > 0) AND (b != 'x)y')), FOREIGN KEY (b, a) REFERENCES s.q (y, x))",
        "app",
    )
    .unwrap();
    let Statement::CreateTable {
        columns,
        constraints,
        ..
    } = stmt
    else {
        panic!("{stmt:?}");
    };
    assert_eq!(columns[0].default_sql.as_deref(), Some("NULL"));
    assert!(!columns[0].nullable);
    assert_eq!(
        columns[1].default_sql.as_deref(),
        Some("coalesce ( f ( 'a, b)' , 1 ) , ( 2 ) )")
    );
    assert_eq!(
        format!("{constraints:?}"),
        r#"[ForeignKey { name: "a_fkey", columns: ["a"], ref_schema: "app", ref_table: "p", ref_columns: [] }, Check { name: "b_check", expr_sql: "b != 'x)y'" }, Check { name: "c", expr_sql: "( a > 0 ) AND ( b != 'x)y' )" }, ForeignKey { name: "", columns: ["b", "a"], ref_schema: "s", ref_table: "q", ref_columns: ["y", "x"] }]"#
    );
    let (t, f, n) = (Some(true), Some(false), None);
    for (sql, l, su, pw) in [
        ("CREATE ROLE r", f, f, None),
        ("CREATE USER r", t, f, None),
        ("CREATE role r WITH", f, f, None),
        ("CREATE USER r WITH SUPERUSER NOLOGIN", f, t, None),
        ("CREATE ROLE r PASSWORD 'a' PASSWORD 'b'", f, f, Some("b")),
        ("CREATE ROLE r LOGIN NOLOGIN SUPERUSER", f, t, None),
        ("ALTER ROLE r", n, n, None),
        ("ALTER USER r", n, n, None),
        ("ALTER ROLE r WITH", n, n, None),
        ("ALTER ROLE r WITH NOLOGIN", f, n, None),
        (
            "ALTER USER r WITH PASSWORD 'a' PASSWORD 'b'",
            n,
            n,
            Some("b"),
        ),
        ("ALTER ROLE r SUPERUSER NOSUPERUSER LOGIN", t, f, None),
    ] {
        let stmt = parse_sql(sql).unwrap();
        assert!(
            matches!(&stmt, Statement::CreateRole { name, can_login, is_superuser, password } if sql.starts_with("CREATE") && name == "r" && (Some(*can_login), Some(*is_superuser), password.as_deref()) == (l, su, pw))
                || matches!(&stmt, Statement::AlterRole { name, can_login, is_superuser, password } if sql.starts_with("ALTER") && name == "r" && (*can_login, *is_superuser, password.as_deref()) == (l, su, pw)),
            "{sql}: {stmt:?}"
        );
    }
    assert!(
        matches!(parse_sql("CREATE ROLE r PASSWORD 123"), Err(e) if e.message == "expected string literal after PASSWORD")
    );
    assert!(
        matches!(parse_sql("ALTER USER r WITH PASSWORD"), Err(e) if e.message == "expected string literal after PASSWORD")
    );
    assert!(matches!(
        parse_sql(r#"CREATE TABLE t ("a,b" INT)"#).unwrap(),
        Statement::CreateTable { columns, .. } if columns[0].name == "a,b"
    ));
    assert!(matches!(
        parse_sql("CREATE TABLE t ()").unwrap(),
        Statement::CreateTable { columns, constraints, .. } if columns.is_empty() && constraints.is_empty()
    ));
    assert!(matches!(
        parse_sql("CREATE TABLE t (a INT, b INT, CONSTRAINT c PRIMARY KEY (b, a), CONSTRAINT u UNIQUE (a, b))").unwrap(),
        Statement::CreateTable { constraints, .. }
            if format!("{constraints:?}") == r#"[PrimaryKey { name: "c", columns: ["b", "a"] }, Unique { name: "u", columns: ["a", "b"] }]"#
    ));
    let qcases = [
        (r#""a""b""#, r#"a"b"#),
        (r#""a""""b""#, r#"a""b"#),
        (r#""plain""#, "plain"),
        ("\"\"\"\"", "\""),
        ("\" \"", " "),
        ("\"한글\"", "한글"),
        ("\"AbC\"", "AbC"),
    ];
    for (q, d) in qcases {
        let sql = format!("CREATE TABLE t ({q} INT CHECK ({q} > 0))");
        let stmt = parse_sql(&sql).unwrap();
        assert!(
            matches!(&stmt, Statement::CreateTable { columns, constraints, .. }
                if columns[0].name == d && matches!(&constraints[0], crate::catalog::TableConstraint::Check { expr_sql, .. }
                    if *expr_sql == format!("{q} > 0") && matches!(super::super::parse_expr_str(expr_sql).unwrap(),
                        crate::sql::ast::Expr::Binary { left, .. } if matches!(&*left, crate::sql::ast::Expr::Column { table: None, name } if name == d)))),
            "{sql}: {stmt:?}"
        );
    }
    use crate::sql::token::{Token, tokenize};
    for (raw, want) in [
        ("1.0", Token::FloatLit(1.0)),
        ("1e0", Token::FloatLit(1.0)),
        ("1e20", Token::FloatLit(1e20)),
        ("1.25", Token::FloatLit(1.25)),
        ("1", Token::IntLit(1)),
    ] {
        let toks = tokenize(raw).unwrap();
        assert_eq!(toks[0], want, "{raw}");
        let round = tokenize(&toks[0].to_sql()).unwrap();
        assert_eq!(round.as_slice(), &[want, Token::Eof], "{raw}");
    }
    let d = tempfile::tempdir().unwrap();
    let g = volume::device::Group::create_image(d.path().join("q.img"), 32 << 20).unwrap();
    let st = std::sync::Arc::new(volume::Store::new(g, Default::default()).unwrap());
    let sl = std::sync::Arc::new(contracts_test_support::MemSlab::default());
    let tb = std::sync::Arc::new(table::engine::TableEngine::new(st.clone(), sl.clone()));
    let pl = contracts::table::PlatformTableClient::new(tb.clone(), tb);
    let rt = std::sync::Arc::new(crate::SingleStoreRouter::new(st));
    let eng = crate::RdbEngine::open(rt, sl, pl, None, Default::default()).unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let s = contracts::rdb::RdbSessionContext::default();
        let q = |x| contracts::rdb::RdbPort::execute_statement_capped(&*eng, &s, x, &[], None);
        let create =
            r#"CREATE TABLE "t""1" ("a""b" INT CHECK ("a""b" > 0), CHECK ("t""1"."a""b" > 0))"#;
        for (x, err) in [
            (create, None),
            (r#"ALTER TABLE "t""1" RENAME TO "t""2""#, None),
            (r#"INSERT INTO "t""2" ("a""b") VALUES (1)"#, None),
            (r#"INSERT INTO "t""2" ("a""b") VALUES (0)"#, Some("23514")),
        ] {
            assert_eq!(q(x).await.err().map(|e| e.sqlstate()), err, "{x}");
        }
    });
}
