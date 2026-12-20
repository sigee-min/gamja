use super::super::ast::{Expr, SelectItem};
use super::{Statement, parse_sql};
use contracts::rdb::{RdbColumnType, RdbErrorCode};

#[test]
fn rejects_explain_analyze_and_keeps_plain_explain() {
    for sql in [
        "EXPLAIN ANALYZE SELECT 1",
        "Explain AnAlYzE SELECT id FROM t",
        "explain analyze update t set v = 2 where id = 1",
        "eXpLaIn aNaLyZe UPDATE t SET v = 2 WHERE id = 1",
    ] {
        let err = parse_sql(sql).expect_err(sql);
        assert_eq!(
            (err.code, err.sqlstate()),
            (RdbErrorCode::FeatureNotSupported, "0A000"),
            "{sql}"
        );
    }
    assert!(matches!(
        parse_sql("EXPLAIN SELECT 1").unwrap(),
        Statement::Explain(s) if matches!(*s, Statement::Select(_))
    ));
    assert!(matches!(
        parse_sql("EXPLAIN UPDATE t SET v = 2 WHERE id = 1").unwrap(),
        Statement::Explain(s) if matches!(*s, Statement::Update(_))
    ));
}

#[test]
fn rejects_duplicate_limit_and_offset_clauses() {
    for sql in [
        "SELECT 1 LIMIT 0 LIMIT 1",
        "SELECT 1 OFFSET 1 OFFSET 0",
        "SELECT 1 LIMIT 1 OFFSET 2 limit 3",
        "SELECT 1 OFFSET 1 LIMIT 1 OFFSET 0",
        "SELECT 1 LIMIT $1 LIMIT $2",
        "SELECT 1 OFFSET $1 OFFSET $2",
        "SELECT 1 LIMIT $1 OFFSET $2 LIMIT $3",
        "SELECT 1 OFFSET $1 LIMIT $2 OFFSET $3",
        "WITH c AS (SELECT 1 LIMIT 1 LIMIT 2) SELECT * FROM c",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
    }
    for sql in [
        "SELECT 1 LIMIT 1",
        "SELECT 1 OFFSET 2",
        "SELECT 1 LIMIT 1 OFFSET 2",
        "SELECT 1 OFFSET $1 LIMIT $2",
        "WITH c AS (SELECT 1 LIMIT 1 OFFSET 2) SELECT * FROM c LIMIT 3 OFFSET 4",
    ] {
        assert!(matches!(parse_sql(sql), Ok(Statement::Select(_))), "{sql}");
    }
    for sql in [
        "START",
        "START WORK",
        "BEGIN , READ ONLY",
        "BEGIN READ WRITE,",
        "SET statement_timeout 0",
        "SET foo = 1 + 2",
        "SET foo =",
        "SET foo = 1,",
        "SET foo = , 1",
        "SET foo = -",
        "SET foo = 1 2",
        "SHOW TRANSACTION ISOLATION",
        "SHOW TRANSACTION ISOLATION;",
        "show transaction isolation",
        "SHOW TRANSACTION ISOLATION foo",
        "SHOW TRANSACTION ISOLATION LEVEL extra",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
    }
    for sql in [
        "START TRANSACTION",
        "BEGIN WORK READ ONLY",
        "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY",
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE",
        "SET TRANSACTION READ ONLY",
        "SET TRANSACTION READ WRITE",
    ] {
        assert!(parse_sql(sql).is_ok(), "{sql}");
    }
    for (sql, val, loc) in [
        ("SET LOCAL statement_timeout = 0", "0", true),
        ("SET statement_timeout TO '2s'", "2s", false),
        ("SET foo = +1, -2.5", "+1, -2.5", false),
    ] {
        assert!(
            matches!(parse_sql(sql), Ok(Statement::Set { value, local, .. }) if value == val && local == loc),
            "{sql}"
        );
    }
    for (sql, expected) in [
        ("SHOW transaction_isolation", "transaction_isolation"),
        ("SHOW TRANSACTION ISOLATION LEVEL", "transaction_isolation"),
        ("ShOw TrAnSaCtIoN iSoLaTiOn LeVeL;", "transaction_isolation"),
        ("SHOW server_version", "server_version"),
        ("SHOW TRANSACTION", "transaction"),
    ] {
        assert!(
            matches!(parse_sql(sql), Ok(Statement::Show(ref name)) if name == expected),
            "{sql}"
        );
    }
    for sql in [
        "CREATE TABLE t (a VARCHAR(bogus))",
        "CREATE TABLE t (a VARCHAR((12)))",
        "CREATE TABLE t (a NUMERIC(1,,2))",
        "CREATE TABLE t (a NUMERIC(0))",
        "CREATE TABLE t (a NUMERIC(10, 11))",
        "CREATE TABLE t (a TIMESTAMP())",
        "CREATE TABLE t (a TIMESTAMP(7))",
        "CREATE TABLE t (a TIMESTAMP WITH)",
        "CREATE TABLE t (a TIMESTAMP WITH ZONE)",
        "CREATE TABLE t (a TIMESTAMP WITHOUT TIME)",
        "CREATE TABLE t (a TEXT(12))",
        "SELECT CAST('x' AS VARCHAR(bogus))",
        "SELECT CAST(1 AS NUMERIC(1,,2))",
        "SELECT CAST('x' AS TIMESTAMP WITHOUT)",
        "SELECT 'x'::VARCHAR(12, 2)",
        "SELECT 'x'::NUMERIC(10,)",
        "SELECT 'x'::TIMESTAMP WITH TIME",
        "SELECT 'x'::TIMESTAMP WITHOUT ZONE",
        "SELECT CAST(NULL AS TIMESTAMPTZ())",
        "SELECT 'x'::TIMESTAMPTZ(bogus)",
        "CREATE TABLE t (a TIMESTAMPTZ(3, 0))",
        "CREATE TABLE t (a TIMESTAMPTZ(-1))",
        "SELECT CAST(NULL AS TIMESTAMPTZ(7))",
        "SELECT CAST(NULL AS TIMESTAMPTZ(3) WITH TIME ZONE)",
        "CREATE TABLE t (a TIMESTAMPTZ WITH TIME ZONE)",
        "SELECT NULL::TIMESTAMPTZ WITHOUT TIME ZONE",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
    }
    assert!(matches!(
        parse_sql("CREATE TABLE t (a VARCHAR(12), b NUMERIC(10,2), c TIMESTAMP(3) WITH TIME ZONE, d TIMESTAMP WITHOUT TIME ZONE, e VARCHAR(12)[], f VECTOR(3))"),
        Ok(Statement::CreateTable { columns, .. })
            if columns.iter().map(|c| &c.col_type).eq([
                &RdbColumnType::Text, &RdbColumnType::Numeric, &RdbColumnType::Timestamptz,
                &RdbColumnType::Timestamp, &RdbColumnType::Array(Box::new(RdbColumnType::Text)),
                &RdbColumnType::Vector(Some(3)),
            ])
    ));
    let (tz, f8) = (RdbColumnType::Timestamptz, RdbColumnType::Float8);
    let tza = RdbColumnType::Array(Box::new(tz.clone()));
    let f8a = RdbColumnType::Array(Box::new(f8.clone()));
    let mut type_cases = vec![
        ("DOUBLE PRECISION".into(), &f8),
        ("DoUbLe PrEcIsIoN".into(), &f8),
        ("FLOAT8".into(), &f8),
        ("FLOAT".into(), &f8),
        ("REAL".into(), &RdbColumnType::Float4),
        ("DOUBLE PRECISION[]".into(), &f8a),
        ("DoUbLe PrEcIsIoN[]".into(), &f8a),
    ];
    for p in ["", "(0)", "(3)", "(6)"] {
        type_cases.extend([
            (format!("TIMESTAMPTZ{p}"), &tz),
            (format!("TIMESTAMPTZ{p}[]"), &tza),
            (format!("TIMESTAMP{p} WITH TIME ZONE"), &tz),
            (format!("TIMESTAMP{p} WITH TIME ZONE[]"), &tza),
        ]);
    }
    for (ty, exp) in type_cases {
        for sql in [
            format!("CREATE TABLE t (a {ty})"),
            format!("SELECT CAST(NULL AS {ty})"),
            format!("SELECT NULL::{ty}"),
        ] {
            let got = match parse_sql(&sql).unwrap() {
                Statement::CreateTable { columns, .. } => columns[0].col_type.clone(),
                Statement::Select(s) => match &s.projection[0] {
                    SelectItem::Expr {
                        expr: Expr::Cast { target, .. },
                        ..
                    } => target.clone(),
                    other => panic!("{sql}: {other:?}"),
                },
                other => panic!("{sql}: {other:?}"),
            };
            assert_eq!(&got, exp, "{sql}");
        }
    }
    let mut bad_types = vec![
        ("DOUBLE".into(), true),
        ("double".into(), true),
        ("DOUBLE[]".into(), true),
        ("DoUbLe".into(), true),
        (r#""SERIAL""#.into(), true),
        (r#""SERIAL"[]"#.into(), true),
    ];
    for w in ["smallserial", "serial", "bigserial"] {
        bad_types.extend([
            (format!("\"{w}\""), true),
            (format!("\"{w}\"[]"), true),
            (w.into(), false),
            (format!("{w}[]"), false),
            (w.to_ascii_uppercase(), false),
        ]);
    }
    for (ty, ddl) in bad_types {
        for sql in [
            ddl.then(|| format!("CREATE TABLE t (v {ty})")),
            ddl.then(|| format!("ALTER TABLE t ADD COLUMN v {ty}")),
            Some(format!("SELECT CAST(1 AS {ty})")),
            Some(format!("SELECT 1::{ty}")),
        ]
        .into_iter()
        .flatten()
        {
            let err = parse_sql(&sql).expect_err(&sql);
            assert_eq!(
                (err.code, err.sqlstate()),
                (RdbErrorCode::UndefinedObject, "42704"),
                "{sql}"
            );
        }
    }
}

#[test]
fn preserves_quoted_implicit_aliases() {
    for (imp, exp, want) in [
        (r#"SELECT 1 "FROM""#, r#"SELECT 1 AS "FROM""#, "FROM"),
        (r#"SELECT 1 "From""#, r#"SELECT 1 AS "From""#, "From"),
        (r#"SELECT 1 "AS""#, r#"SELECT 1 AS "AS""#, "AS"),
        (
            r#"SELECT "WHERE".id FROM t "WHERE""#,
            r#"SELECT "WHERE".id FROM t AS "WHERE""#,
            "WHERE",
        ),
        (
            r#"SELECT "WhErE".id FROM t "WhErE""#,
            r#"SELECT "WhErE".id FROM t AS "WhErE""#,
            "WhErE",
        ),
        (
            r#"INSERT INTO t VALUES (1) RETURNING id "FROM""#,
            r#"INSERT INTO t VALUES (1) RETURNING id AS "FROM""#,
            "FROM",
        ),
        (
            r#"UPDATE t "SET" SET a = 1 RETURNING a "From""#,
            r#"UPDATE t AS "SET" SET a = 1 RETURNING a AS "From""#,
            "From",
        ),
    ] {
        for sql in [imp, exp] {
            let stmt = parse_sql(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let alias = match &stmt {
                Statement::Select(s) if !s.from.is_empty() => {
                    assert!(
                        matches!(
                            &s.projection[0],
                            SelectItem::Expr { expr: Expr::Column { table: Some(t), name }, alias: None }
                                if t == want && name == "id"
                        ),
                        "{sql}"
                    );
                    &s.from[0].alias
                }
                Statement::Select(s) => match &s.projection[0] {
                    SelectItem::Expr { alias, .. } => alias,
                    other => panic!("{sql}: {other:?}"),
                },
                Statement::Insert(i) => match &i.returning[0] {
                    SelectItem::Expr { alias, .. } => alias,
                    other => panic!("{sql}: {other:?}"),
                },
                Statement::Update(u) => {
                    assert_eq!(u.alias.as_deref(), Some("SET"), "{sql}");
                    match &u.returning[0] {
                        SelectItem::Expr { alias, .. } => alias,
                        other => panic!("{sql}: {other:?}"),
                    }
                }
                other => panic!("{sql}: {other:?}"),
            };
            assert_eq!(alias.as_deref(), Some(want), "{sql}");
        }
    }
    assert!(matches!(
        parse_sql(r#"SELECT 1 "FROM" FROM t WHERE id = 1 ORDER BY id"#),
        Ok(Statement::Select(s))
            if matches!(&s.projection[0], SelectItem::Expr { alias: Some(a), .. } if a == "FROM")
                && s.from[0].alias.is_none() && s.selection.is_some() && s.order_by.len() == 1
    ));
    assert!(matches!(
        parse_sql("SELECT a.id FROM t a JOIN u b ON a.id = b.id"),
        Ok(Statement::Select(s))
            if s.from[0].alias.as_deref() == Some("a")
                && s.joins[0].table.alias.as_deref() == Some("b")
    ));
    assert!(matches!(
        parse_sql("SELECT id FROM t AS OF SYSTEM TIME 1 WHERE id = 1"),
        Ok(Statement::Select(s))
            if s.from[0].alias.is_none()
                && s.from[0].as_of_system_time.is_some()
                && s.selection.is_some()
    ));
    assert!(matches!(
        parse_sql("UPDATE t SET a = 1 WHERE id = 1"),
        Ok(Statement::Update(u)) if u.alias.is_none() && u.selection.is_some()
    ));
    assert!(matches!(
        parse_sql("SELECT 1 AS of"),
        Ok(Statement::Select(s))
            if matches!(&s.projection[0], SelectItem::Expr { alias: Some(a), .. } if a == "of")
    ));
}
