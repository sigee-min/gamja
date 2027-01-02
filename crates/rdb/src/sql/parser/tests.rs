use super::super::ast::{Expr, SelectItem};
use super::{Statement, parse_expr_str, parse_sql, parse_sql_with_set_values};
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
    for (tpl, want, want_as_of) in [
        (r#"SELECT 1{a} "FROM""#, "FROM", false),
        (r#"SELECT 1{a} "From""#, "From", false),
        (r#"SELECT 1{a} "AS""#, "AS", false),
        (
            r#"SELECT "WHERE".id FROM t{a} "WHERE""#,
            "WHERE.id:WHERE",
            false,
        ),
        (
            r#"SELECT "WhErE".id FROM t{a} "WhErE""#,
            "WhErE.id:WhErE",
            false,
        ),
        (
            r#"INSERT INTO t VALUES (1) RETURNING id{a} "FROM""#,
            "FROM",
            false,
        ),
        (
            r#"UPDATE t{a} "SET" SET a=1 RETURNING a{a} "From""#,
            "SET:From",
            false,
        ),
        (
            r#"SELECT 1 "FROM" FROM t WHERE id=1 ORDER BY id"#,
            "FROM",
            false,
        ),
        (
            "SELECT a.id FROM t a JOIN u b ON a.id=b.id",
            "a.id:a:Inner:b",
            false,
        ),
        (
            r#"SELECT * FROM a{a} "FULL" JOIN b ON TRUE"#,
            "FULL:Inner",
            false,
        ),
        ("SELECT * FROM a LEFT JOIN b ON TRUE", "Left", false),
        ("SELECT * FROM a RIGHT JOIN b ON TRUE", "Right", false),
        ("SELECT * FROM a CROSS JOIN b", "Cross", false),
        ("SELECT * FROM t AS OF", "of", false),
        ("SELECT id FROM t AS of WHERE id=1", "of", false),
        ("SELECT * FROM t of", "of", false),
        (r#"SELECT * FROM t{a} "OF""#, "OF", false),
        ("SELECT * FROM t AS of JOIN u ON TRUE", "of:Inner", false),
        ("SELECT id FROM t AS OF SYSTEM TIME 1 WHERE id=1", "", true),
        (
            "SELECT id FROM t AS OF SYSTEM TIME 1{a} of WHERE id=1",
            "of",
            true,
        ),
        (
            "SELECT id FROM t{a} a AS OF SYSTEM TIME 1 WHERE id=1",
            "a",
            true,
        ),
        (
            "SELECT id FROM t{a} of AS OF SYSTEM TIME 1 WHERE id=1",
            "of",
            true,
        ),
        ("UPDATE t SET a=1 WHERE id=1", "", false),
        ("UPDATE t AS of SET k=1", "of", false),
        ("DELETE FROM t AS of WHERE k=1", "of", false),
        ("SELECT 1 AS of", "of", false),
    ] {
        let al = &["", " AS"][..usize::from(tpl.contains("{a}")) + 1];
        for sql in al.iter().map(|a| tpl.replace("{a}", a)) {
            let (mut got, item) = (Vec::new(), parse_sql(&sql).unwrap());
            let (expr, w, o) = match item {
                Statement::Select(s) => {
                    let f = s.from.first();
                    let as_of = f.is_some_and(|x| x.as_of_system_time.is_some());
                    got.extend(f.and_then(|x| x.alias.clone()));
                    if let Some(j) = s.joins.first() {
                        got.push(format!("{:?}", j.kind));
                        got.extend(j.table.alias.clone());
                    }
                    assert_eq!(as_of, want_as_of, "{sql}");
                    (s.projection, s.selection.is_some(), s.order_by.len())
                }
                Statement::Insert(i) => (i.returning, false, 0),
                Statement::Update(u) => {
                    got.extend(u.alias);
                    (u.returning, u.selection.is_some(), 0)
                }
                Statement::Delete(d) => {
                    got.extend(d.alias);
                    (d.returning, d.selection.is_some(), 0)
                }
                other => panic!("{sql}: {other:?}"),
            };
            let wo = (sql.contains("WHERE "), sql.contains("ORDER").into());
            assert_eq!((w, o), wo, "{sql}");
            if let Some(SelectItem::Expr { expr, alias }) = expr.first() {
                if let Expr::Column {
                    table: Some(t),
                    name,
                } = expr
                {
                    got.insert(0, format!("{t}.{name}"));
                }
                got.extend(alias.clone());
            }
            assert_eq!(got.join(":"), want, "{sql}");
        }
    }
    for sql in [
        "SELECT * FROM a FULL JOIN b ON TRUE",
        "SELECT * FROM a fUlL jOiN b ON TRUE",
        "SELECT * FROM a FULL OUTER JOIN b ON TRUE",
        "SELECT * FROM a x FULL JOIN b ON TRUE",
        "SELECT * FROM a AS x FULL JOIN b ON TRUE",
        "SELECT * FROM a JOIN b ON TRUE FULL JOIN c ON TRUE",
    ] {
        let err = parse_sql(sql).expect_err(sql);
        assert_eq!(
            (err.code, err.sqlstate()),
            (RdbErrorCode::FeatureNotSupported, "0A000"),
            "{sql}"
        );
    }
    for sql in [
        "SELECT * FROM t AS OF SYSTEM",
        "SELECT * FROM t AS OF SYSTEM TIME",
        "SELECT * FROM t AS OF SYSTEM TIME WHERE id=1",
        "SELECT * FROM t AS OF SYSTEM TIME 1 AS OF SYSTEM TIME 2",
        "SELECT * FROM t AS OF SYSTEM TIME 1 a AS OF SYSTEM TIME 2",
        "SELECT * FROM t AS a AS OF SYSTEM TIME 1 AS OF SYSTEM TIME 2",
        r#"SELECT * FROM t AS "OF" SYSTEM TIME 1"#,
        "SELECT NULLIF()",
        "SELECT NULLIF(1)",
        "SELECT nullif(1, 2, 3)",
        "SELECT CASE WHEN FALSE THEN NULLIF(1) ELSE 7 END",
        "SELECT NULLIF(1, NULLIF(2, 3, 4))",
        "SELECT NULLIF(*)",
        "SELECT NULLIF(DISTINCT 1, 2)",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
    }
    for (sql, sch, nm, len) in [
        ("SELECT NULLIF(1, 2)", None, "nullif", 2),
        ("SELECT NULLIF(NULLIF(a, b), 1 / 0)", None, "nullif", 2),
        (r#"SELECT "nullif"(1)"#, None, "nullif", 1),
        (r#"SELECT "NULLIF"(1, 2, 3)"#, None, "NULLIF", 3),
        ("SELECT s.nullif(1)", Some("s"), "nullif", 1),
    ] {
        assert!(
            matches!(
                parse_sql(sql),
                Ok(Statement::Select(s)) if matches!(
                    s.projection.as_slice(),
                    [SelectItem::Expr { expr: Expr::Function { schema, name, args, .. }, .. }]
                        if schema.as_deref() == sch && name == nm && args.len() == len
                )
            ),
            "{sql}"
        );
    }
}

#[test]
fn binary_operators_bind_by_strength_and_fold_left() {
    // Parentheses leave no node of their own, so equal debug text means equal trees.
    let tree = |sql: &str| format!("{:?}", parse_expr_str(sql).expect(sql));
    let levels: [&[&str]; 4] = [
        &["||", "<->", "<=>", "<#>"],
        &["+", "-"],
        &["*", "/", "%"],
        &["->", "->>"],
    ];
    let ops = || {
        (0..)
            .zip(levels)
            .flat_map(|(l, ops)| ops.iter().map(move |op| (l, op)))
    };
    for (l, x) in ops() {
        for (r, y) in ops() {
            let flat = format!("-a {x} -b::int8 {y} -c");
            let grouped = if r > l {
                format!("(-a) {x} ((-(b::int8)) {y} (-c))")
            } else {
                format!("((-a) {x} (-(b::int8))) {y} (-c)")
            };
            assert_eq!(tree(&flat), tree(&grouped), "{flat}");
        }
        for (sql, want) in [
            (format!("a {x}"), "unexpected token Eof in expression"),
            (
                format!("a {x} b c"),
                "unexpected trailing token in expression",
            ),
        ] {
            assert_eq!(parse_expr_str(&sql).unwrap_err().message, want, "{sql}");
        }
    }
    for (flat, grouped) in [
        ("a-1-2", "(a - 1) - 2"),
        ("(a + b) * c - d", "((a + b) * c) - d"),
        ("a || b + c * d -> e", "a || (b + (c * (d -> e)))"),
        ("a -> b * c + d || e", "(((a -> b) * c) + d) || e"),
        (
            "a BETWEEN b + c AND d - e AND f",
            "(a BETWEEN (b + c) AND (d - e)) AND f",
        ),
        ("a || b LIKE c || d AND e", "((a || b) LIKE (c || d)) AND e"),
        ("a + b < c - d", "(a + b) < (c - d)"),
        ("a - b IN (c - d - e, f)", "(a - b) IN ((c - d) - e, f)"),
    ] {
        assert_eq!(tree(flat), tree(grouped), "{flat}");
    }
    assert_ne!(tree("a - (b - c)"), tree("a - b - c"));
    let mut chain = parse_expr_str(&format!("a{}", " - a".repeat(300))).unwrap();
    let mut folds = 0;
    while let Expr::Binary { left, right, .. } = chain {
        assert!(matches!(*right, Expr::Column { .. }));
        (chain, folds) = (*left, folds + 1);
    }
    assert_eq!(folds, 300);
}

#[test]
fn set_returns_joined_text_and_separate_values() {
    for (list, joined, separate) in [
        ("1", "1", &["1"][..]),
        ("'a,b', \"C,d\", e", "a,b, C,d, e", &["a,b", "C,d", "e"]),
        ("-1, +2.5", "-1, +2.5", &["-1", "+2.5"]),
    ] {
        let (stmt, values) =
            parse_sql_with_set_values(&format!("SET LOCAL v = {list}"), "public").expect(list);
        assert!(
            matches!(stmt, Statement::Set { name, value, local: true } if name == "v" && value == joined),
            "{list}"
        );
        assert_eq!(values.expect(list), separate, "{list}");
    }
    for (list, want) in [
        ("", "expected value in SET assignment, found Eof"),
        ("1,", "expected value in SET assignment, found Eof"),
        ("1,,2", "expected value in SET assignment, found Comma"),
        ("-", "expected numeric literal after '-', found Eof"),
    ] {
        let err = parse_sql(&format!("SET v = {list}")).expect_err(list);
        assert_eq!(
            (err.sqlstate(), err.message.as_str()),
            ("42601", want),
            "{list}"
        );
    }
}
