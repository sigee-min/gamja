use super::*;

#[test]
fn length_and_octet_length_semantics() {
    let session = RdbSessionContext::default();
    let params = [
        RdbValue::Bytea(vec![0x00, 0x7f, 0xff]),
        RdbValue::Text("x".into()),
    ];
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session: &session,
        params: &params,
        region: "us-east-1",
        outbox: &mut outbox,
    };
    let (cols, vals) = ([(None, "c".into())], [RdbValue::Text("가a".into())]);
    let row = EvalRow {
        columns: &cols,
        values: &vals,
    };
    let i = RdbValue::Int4;
    for (arg, wl, wo) in [
        ("CAST('abc' AS bytea)", RdbValue::Int4(3), RdbValue::Int4(3)),
        ("CAST('' AS bytea)", RdbValue::Int4(0), RdbValue::Int4(0)),
        ("$1", RdbValue::Int4(3), RdbValue::Int4(3)),
        ("NULL", RdbValue::Null, RdbValue::Null),
        ("'가a'", RdbValue::Int4(2), RdbValue::Int4(4)),
        ("coalesce(NULL, NULL)", RdbValue::Null, RdbValue::Null),
        ("coalesce($1, 1 / 0)", RdbValue::Int4(3), RdbValue::Int4(3)),
        ("coalesce($2, 1 / 0)", RdbValue::Int4(1), RdbValue::Int4(1)),
        (
            "coalesce(NULL, '가a', 1 / 0)",
            RdbValue::Int4(2),
            RdbValue::Int4(4),
        ),
        (
            "pg_catalog.coalesce(NULL, '가a', aws_sqs.send_message('q', 'b'))",
            RdbValue::Int4(2),
            RdbValue::Int4(4),
        ),
        ("CASE WHEN FALSE THEN 1 / 0 ELSE $1 END", i(3), i(3)),
        ("CASE WHEN FALSE THEN 1 / 0 ELSE $2 END", i(1), i(1)),
        ("CASE 1 WHEN 2 THEN 'x' END", RdbValue::Null, RdbValue::Null),
        (
            "CASE 1 WHEN 2 THEN aws_sqs.send_message('q','b') ELSE CASE WHEN FALSE THEN 1/0 ELSE c END END",
            i(2),
            i(4),
        ),
        ("CASE WHEN FALSE THEN 1/0 ELSE lower('AB') END", i(2), i(2)),
        ("$2::text", i(1), i(1)),
        ("CAST($1 AS bytea)", i(3), i(3)),
        ("CAST($1 AS bytea)::bytea", i(3), i(3)),
        ("c::text::text", i(2), i(4)),
        ("CAST(NULL AS bytea)", RdbValue::Null, RdbValue::Null),
        ("NULL::text", RdbValue::Null, RdbValue::Null),
        ("coalesce($2::text, 1 / 0)", i(1), i(1)),
        ("trim($2)", i(1), i(1)),
        ("btrim($2)", i(1), i(1)),
        ("trim(' \t가\u{00a0} ')", i(3), i(6)),
        ("btrim('\t가\u{00a0}')", i(3), i(6)),
        ("trim('   ')", i(0), i(0)),
        ("btrim(lower('   '))", i(0), i(0)),
        ("btrim(lower(' \t가A\u{00a0} '))", i(4), i(7)),
        ("btrim(NULL)", RdbValue::Null, RdbValue::Null),
        ("pg_catalog.trim('a b')", i(3), i(3)),
        ("trim(123)", i(3), i(3)),
        ("coalesce(btrim($2), 1 / 0)", i(1), i(1)),
        ("$2 || ''", i(1), i(1)),
        ("'' || $2", i(1), i(1)),
        ("c || ''", i(2), i(4)),
        ("'' || c", i(2), i(4)),
        ("'' || ''", i(0), i(0)),
        ("NULL || ''", RdbValue::Null, RdbValue::Null),
        ("'' || NULL", RdbValue::Null, RdbValue::Null),
        ("123 || ''", i(3), i(3)),
        ("'' || 123", i(3), i(3)),
        ("($2 || 'a') || ''", i(2), i(2)),
        ("'' || ($2 || 'a')", i(2), i(2)),
        ("btrim(lower('  가A  ')) || $2", i(3), i(5)),
        ("lower('AB') || btrim(lower('  가  '))", i(3), i(5)),
    ] {
        for (f, w) in [("length", wl), ("octet_length", wo)] {
            let expr = crate::sql::parse_expr_str(&format!("{f}({arg})")).unwrap();
            assert_eq!(eval_expr(&expr, &row, &mut ctx).unwrap(), w, "{f}({arg})");
        }
    }
    let hits = std::cell::Cell::new(0);
    let hook = |e: &Expr| {
        matches!(e, Expr::Column { name, .. } if name == "c").then(|| {
            hits.set(hits.get() + 1);
            RdbValue::Text("bound".into())
        })
    };
    let be =
        crate::sql::parse_expr_str("octet_length(CASE WHEN FALSE THEN 1/0 ELSE c END)").unwrap();
    let got = eval_expr_with_agg(&be, &row, &mut ctx, Some(&hook), &mut |_, _| unreachable!());
    assert_eq!((got.unwrap(), hits.get()), (i(5), 1));
    let t = |s: &str| RdbValue::Text(s.into());
    for (sql, want) in [
        ("($2::text) IS NULL", RdbValue::Bool(false)),
        ("(CAST($1 AS bytea)) IS NOT NULL", RdbValue::Bool(true)),
        ("(NULL::text) IS NULL", RdbValue::Bool(true)),
        ("(CAST(NULL AS bytea)) IS NOT NULL", RdbValue::Bool(false)),
        ("$2::text", RdbValue::Text("x".into())),
        ("CAST($1 AS bytea)", RdbValue::Bytea(vec![0x00, 0x7f, 0xff])),
        ("trim($2)", RdbValue::Text("x".into())),
        ("btrim('  x  ')", RdbValue::Text("x".into())),
        ("trim('  x')", RdbValue::Text("x".into())),
        ("btrim('x  ')", RdbValue::Text("x".into())),
        ("btrim(lower('  AB  '))", RdbValue::Text("ab".into())),
        ("trim(lower('  AB'))", RdbValue::Text("ab".into())),
        ("btrim(lower('AB  '))", RdbValue::Text("ab".into())),
        ("trim(upper('  a가  '))", RdbValue::Text("A가".into())),
        ("btrim(lower('AB'))", RdbValue::Text("ab".into())),
        ("btrim(lower('   '))", RdbValue::Text("".into())),
        ("trim(lower(''))", RdbValue::Text("".into())),
        (
            "btrim(lower(' \t가A\u{00a0} '))",
            RdbValue::Text("\t가a\u{00a0}".into()),
        ),
        (
            "trim('\t가\u{00a0}')",
            RdbValue::Text("\t가\u{00a0}".into()),
        ),
        (
            "btrim(' \tx\u{00a0} ')",
            RdbValue::Text("\tx\u{00a0}".into()),
        ),
        ("trim(NULL)", RdbValue::Null),
        ("(btrim($2)) IS NULL", RdbValue::Bool(false)),
        ("trim(123)", RdbValue::Text("123".into())),
        ("$2 || ''", RdbValue::Text("x".into())),
        ("'' || $2", RdbValue::Text("x".into())),
        ("c || ''", RdbValue::Text("가a".into())),
        ("'' || c", RdbValue::Text("가a".into())),
        ("'' || ''", RdbValue::Text("".into())),
        ("$2 || NULL", RdbValue::Null),
        ("123 || ''", RdbValue::Text("123".into())),
        ("'1.50'::numeric || ''", RdbValue::Text("1.50".into())),
        ("'{}'::jsonb || ''", RdbValue::Text("{}".into())),
        ("($2 || '') IS NULL", RdbValue::Bool(false)),
        ("('' || $2) IS NULL", RdbValue::Bool(false)),
        ("btrim(lower('  A  ')) || $2", t("ax")),
        ("$2 || btrim(lower('  가  '))", t("x가")),
        ("btrim(lower(' A ')) || btrim(lower(' B '))", t("ab")),
        ("lower('A') || btrim(lower(' B '))", t("ab")),
        ("lower('A') || c", t("a가a")),
        ("c || lower('A')", t("가aa")),
        ("btrim(lower('   A   ')) || $2 || c", t("ax가a")),
        ("$2 || 'y' || c", t("xy가a")),
        ("btrim(lower('  A  ')) || 123", t("a123")),
        ("123 || btrim(lower('  A  '))", t("123a")),
        ("btrim(lower(' A ')) || (1=1)", t("at")),
        ("btrim(lower('  A  ')) || abs('-1.5'::numeric)", t("a1.5")),
        ("btrim(lower(' A ')) || CAST('{}' AS jsonb)", t("a{}")),
        ("btrim(lower(' A ')) || NULL", RdbValue::Null),
        ("NULL || btrim(lower(' A '))", RdbValue::Null),
        ("coalesce($2)", RdbValue::Text("x".into())),
        ("coalesce(NULL)", RdbValue::Null),
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        assert_eq!(eval_expr(&expr, &row, &mut ctx).unwrap(), want, "{sql}");
    }
    for sql in [
        "octet_length(c::text::text)",
        "octet_length(trim(btrim(c)))",
        "octet_length(btrim(lower(c)))",
        "octet_length(c || '')",
        "octet_length('' || c)",
    ] {
        hits.set(0);
        let ce = crate::sql::parse_expr_str(sql).unwrap();
        let got = eval_expr_with_agg(&ce, &row, &mut ctx, Some(&hook), &mut |_, _| unreachable!());
        assert_eq!((got.unwrap(), hits.get()), (i(5), 1), "{sql}");
    }
    hits.set(0);
    let ne = crate::sql::parse_expr_str("octet_length(btrim(lower(c)) || '!')").unwrap();
    let got = eval_expr_with_agg(&ne, &row, &mut ctx, Some(&hook), &mut |_, _| unreachable!());
    assert_eq!((got.unwrap(), hits.get()), (i(6), 1));
    hits.set(0);
    let pe = crate::sql::parse_expr_str("btrim(lower(c))").unwrap();
    let ph = |e: &Expr| {
        matches!(e, Expr::Column { name, .. } if name == "c").then(|| {
            hits.set(hits.get() + 1);
            RdbValue::Text(" \t가A\u{00a0} ".into())
        })
    };
    let got = eval_expr_with_agg(&pe, &row, &mut ctx, Some(&ph), &mut |_, _| unreachable!());
    assert_eq!(
        (got.unwrap(), hits.get()),
        (RdbValue::Text("\t가a\u{00a0}".into()), 1)
    );
    for (sql, msg) in [
        ("length()", "function requires 1 argument"),
        ("octet_length()", "octet_length requires 1 argument"),
        ("trim()", "function requires 1 argument"),
        ("btrim()", "function requires 1 argument"),
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        let err = eval_expr(&expr, &row, &mut ctx).unwrap_err();
        assert_eq!(err.message, msg, "{sql}");
    }
    for (sql, want) in [
        ("lower(DISTINCT 'A')", "42601"),
        ("version(*)", "42601"),
        ("btrim(DISTINCT 'a')", "42601"),
        ("trim(*)", "42601"),
        ("trim(1 / 0)", "22012"),
        ("btrim(1 / 0)", "22012"),
        ("now(1)", "42883"),
        ("clock_timestamp(1)", "42883"),
        ("statement_timestamp(1)", "42883"),
        ("transaction_timestamp(1)", "42883"),
        ("current_database(1)", "42883"),
        ("\"current_schema\"(1)", "42883"),
        ("\"current_user\"(1)", "42883"),
        ("session_user(1)", "42883"),
        ("version(1)", "42883"),
        ("row(*)", "42601"),
        (r#""ROW"(1, 2) = "ROW"(1, 2)"#, "42883"),
        (r#""row"(1, 2) = "row"(1, 2)"#, "42883"),
        ("public.row(1, 2) = public.row(1, 2)", "42883"),
        ("aws_commons.create_sqs_queue_arn(DISTINCT 'q')", "42883"),
        ("bogus.lower('ABC')", "42883"),
        ("bogus.trim('a')", "42883"),
        ("bogus.btrim(1 / 0)", "42883"),
        ("bogus.now()", "42883"),
        ("aws_commons.lower('ABC')", "42883"),
        ("aws_sqs.now()", "42883"),
        ("bogus.lower(1 / 0)", "42883"),
        ("bogus.lower(aws_sqs.send_message('q', 'b'))", "42883"),
        ("bogus.coalesce('a')", "42883"),
        ("coalesce(DISTINCT 'a')", "42601"),
        ("coalesce(*)", "42601"),
        ("coalesce()", "42601"),
        ("COALESCE()", "42601"),
        ("CASE WHEN TRUE THEN 1 ELSE COALESCE() END", "42601"),
        (r#""COALESCE"()"#, "42883"),
        (r#""coalesce"()"#, "42883"),
        ("pg_catalog.coalesce()", "42883"),
        ("coalesce(NULL, 1 / 0)", "22012"),
        ("coalesce(1 / 0, 'a')", "22012"),
        ("pg_catalog.coalesce(DISTINCT 'a')", "42883"),
        ("aws_commons.create_sqs_queue_arn()", "42883"),
        (
            "aws_commons.create_sqs_queue_arn('q','us-east-1','000000000000',aws_sqs.send_message('q','b'))",
            "42883",
        ),
        ("aws_sqs.send_message('q')", "42883"),
        ("aws_sqs.send_message('q','b','g','d',1 / 0)", "42883"),
        ("CASE 1 ELSE 9 END", "42601"),
        ("CASE 1 END", "42601"),
        ("CASE WHEN FALSE THEN 'a' ELSE 1 / 0 END", "22012"),
        ("CASE WHEN 1 / 0 = 0 THEN 'a' ELSE $1 END", "22012"),
        ("CASE WHEN 1 THEN 7 ELSE 9 END", "42804"),
        (
            "CASE WHEN 1 THEN 7 ELSE aws_sqs.send_message('q','b') END",
            "42804",
        ),
        ("+TRUE", "42804"),
        ("+$2", "42804"),
        ("-$2", "42804"),
        ("-(CAST('-9223372036854775808' AS int8))", "22003"),
        ("abs(CAST('-9223372036854775808' AS int8))", "22003"),
        ("9223372036854775807 + 1", "22003"),
        ("CAST('-9223372036854775808' AS int8) - 1", "22003"),
        ("9223372036854775807 * 2", "22003"),
        ("CAST('-9223372036854775808' AS int8) / -1", "22003"),
        ("-(CAST('-32768' AS int2))", "22003"),
        ("abs(CAST('-2147483648' AS int4))", "22003"),
        ("1 / 0", "22012"),
        ("1 % 0", "22012"),
        ("CAST('abc' AS int8)", "22P02"),
        ("CAST('\\xzz' AS bytea)", "22P02"),
        ("CAST(1 AS bytea)", "42804"),
        ("CAST($1 AS vector(2))", "42804"),
        ("'[1,2]'::vector(3)", "22P02"),
        ("'not-json'::jsonb", "22P02"),
        ("+CAST('NaN' AS numeric)", "22P02"),
        ("CAST('NaN' AS float8)::bigint", "22003"),
        ("CAST('Infinity' AS float4)::int4", "22003"),
        ("CAST('-Infinity' AS float8)::smallint", "22003"),
        ("CAST('9223372036854775808' AS float8)::bigint", "22003"),
        ("ARRAY[] <-> ARRAY[]", "22P02"),
        ("ARRAY[1e100] <-> '[1]'", "22003"),
        ("ARRAY[1] <-> ARRAY[CAST('NaN' AS float4)]", "22P02"),
        ("'' || (1 / 0)", "22012"),
        ("(1 / 0) || ''", "22012"),
        ("NULL || (1 / 0)", "22012"),
        ("(1 / 0) || aws_sqs.send_message('q','b')", "22012"),
    ] {
        let res = crate::sql::parse_expr_str(sql).and_then(|e| eval_expr(&e, &row, &mut ctx));
        assert_eq!(
            res.as_ref().map_err(|e| e.sqlstate()),
            Err(want),
            "{sql}: {res:?}"
        );
    }
    for sql in [
        "coalesce()",
        "COALESCE()",
        "CASE WHEN TRUE THEN 1 ELSE COALESCE() END",
    ] {
        assert_eq!(
            crate::sql::parse_expr_str(sql).unwrap_err().sqlstate(),
            "42601",
            "{sql}"
        );
    }
    assert!(ctx.outbox.is_empty());
    for (sql, want) in [
        ("+aws_sqs.send_message('q','b')", "42804"),
        ("aws_sqs.send_message('q','b') || (1 / 0)", "22012"),
    ] {
        assert_eq!(
            crate::sql::parse_expr_str(sql)
                .and_then(|e| eval_expr(&e, &row, &mut ctx))
                .unwrap_err()
                .sqlstate(),
            want,
            "{sql}"
        );
        assert_eq!(ctx.outbox.drain(..).count(), 1, "{sql}");
    }
    for (sql, want) in [
        ("CASE WHEN NULL THEN 1 WHEN TRUE THEN 2 ELSE 3 END", 2),
        ("CASE 1 WHEN 1 THEN 7 END", 7),
        (
            "CASE WHEN TRUE THEN 5 WHEN (1 / 0) = 0 THEN 9 ELSE 1 / 0 END",
            5,
        ),
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        assert_eq!(
            eval_expr(&expr, &row, &mut ctx).unwrap(),
            RdbValue::Int8(want),
            "{sql}"
        );
    }
    for (sql, want) in [
        ("lower('ABC')", "abc"),
        ("pg_catalog.lower('ABC')", "abc"),
        (
            "aws_commons.create_sqs_queue_arn('q')",
            "arn:aws:sqs:us-east-1:000000000000:q",
        ),
        (
            "aws_commons.create_sqs_queue_arn('q','eu-west-1','123456789012')",
            "arn:aws:sqs:eu-west-1:123456789012:q",
        ),
        ("aws_sqs.send_message('q','b')", "staged"),
        ("aws_sqs.send_message('q','b','g','d')", "staged"),
        (
            "coalesce(NULL, aws_sqs.send_message('q','b'), 1 / 0)",
            "staged",
        ),
        (
            "CASE WHEN FALSE THEN 1 / 0 ELSE aws_sqs.send_message('q','b') END",
            "staged",
        ),
        ("aws_sqs.send_message('q','b') || ''", "staged"),
        ("'' || aws_sqs.send_message('q','b')", "staged"),
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        assert_eq!(
            eval_expr(&expr, &row, &mut ctx).unwrap(),
            RdbValue::Text(want.into()),
            "{sql}"
        );
    }
    assert_eq!(ctx.outbox.len(), 6);
    for (m, (g, d)) in ctx.outbox.drain(..).zip([
        (None, None),
        (Some("g"), Some("d")),
        (None, None),
        (None, None),
        (None, None),
        (None, None),
    ]) {
        assert_eq!((m.queue_url_or_arn.as_str(), m.body.as_str()), ("q", "b"));
        assert_eq!(m.message_group_id.as_deref(), g);
        assert_eq!(m.message_deduplication_id.as_deref(), d);
    }
    for sql in [
        "version()",
        "now()",
        "lower('A')",
        "CURRENT_TIMESTAMP",
        "CURRENT_USER",
        "CURRENT_SCHEMA",
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        assert!(eval_expr(&expr, &row, &mut ctx).is_ok(), "{sql}");
    }
    assert!(matches!(
        crate::sql::parse_expr_str("COUNT(*)"),
        Ok(Expr::Aggregate(AggCall::CountStar))
    ));
    assert!(matches!(
        crate::sql::parse_expr_str("COUNT(DISTINCT x)"),
        Ok(Expr::Aggregate(AggCall::Expr { distinct: true, .. }))
    ));
    for sql in ["row()", "row(1, 2)", "RoW(1, 2)"] {
        assert!(
            matches!(crate::sql::parse_expr_str(sql), Ok(Expr::Row(_))),
            "{sql}"
        );
    }
    for (sql, want_schema, want_name) in [
        (r#""ROW"(1, 2)"#, None, "ROW"),
        (r#""row"(1, 2)"#, None, "row"),
        ("public.row(1, 2)", Some("public"), "row"),
        (r#""coalesce"()"#, None, "coalesce"),
        ("pg_catalog.coalesce()", Some("pg_catalog"), "coalesce"),
    ] {
        assert!(
            matches!(
                crate::sql::parse_expr_str(sql),
                Ok(Expr::Function { ref schema, ref name, .. })
                    if schema.as_deref() == want_schema && name == want_name
            ),
            "{sql}"
        );
    }
    let bad = Expr::Function {
        schema: None,
        name: "lower".into(),
        args: vec![Expr::Literal(RdbValue::Text("A".into()))],
        star: false,
        distinct: true,
    };
    assert_eq!(
        eval_expr(&bad, &row, &mut ctx).unwrap_err().sqlstate(),
        "42601"
    );
    for (sql, want) in [
        ("'İ' ILIKE '__'", Some(true)),
        ("'İ' LIKE '_'", Some(true)),
        ("'ΑΣ' ILIKE 'ας'", Some(true)),
        ("'Σ' ILIKE 'ς'", Some(false)),
        ("'αα' LIKE '%β'", Some(false)),
        ("'αβ' LIKE '%β'", Some(true)),
        ("'ab' LIKE 'ab%ab'", Some(false)),
        ("'AΣ' ILIKE 'A%'", Some(true)),
        ("'K' ILIKE 'K'", Some(true)),
        ("12345 LIKE '%34%'", Some(true)),
        ("'\\x007fff' LIKE $1", Some(true)),
        ("'AbC' NOT ILIKE 'abc'", Some(false)),
        ("NULL NOT LIKE '%'", None),
        (
            "'9007199254740992'::numeric = '9007199254740993'::numeric",
            Some(false),
        ),
        (
            "'9007199254740992'::numeric < '9007199254740993'::numeric",
            Some(true),
        ),
        (
            "9007199254740992 = '9007199254740993'::numeric",
            Some(false),
        ),
        ("'9007199254740993'::numeric > 9007199254740992", Some(true)),
        ("9007199254740993 = '9007199254740993'::numeric", Some(true)),
        ("'1.0'::numeric = '1.00'::numeric", Some(true)),
        ("'1.20e+3'::numeric = '1200'::numeric", Some(true)),
        ("'-0.00'::numeric = 0", Some(true)),
        ("'1e-999'::numeric > 0", Some(true)),
        ("'1e999'::numeric < '1e1000'::numeric", Some(true)),
        ("CAST(NULL AS numeric) = '1.0'::numeric", None),
        ("9007199254740992::float8 = 9007199254740993", Some(true)),
        ("'[2]'::vector < '[10]'::vector", Some(true)),
        ("'[-2]'::vector < '[-1]'::vector", Some(true)),
        ("'[-0.5]'::vector < '[-0.25]'::vector", Some(true)),
        ("'[1,2]'::vector < '[1,10]'::vector", Some(true)),
        ("'[1,2]'::vector < '[1,2,0]'::vector", Some(true)),
        ("'[1,2,0]'::vector > '[1,2]'::vector", Some(true)),
        ("'[1,2]'::vector = '[1.0,2.0]'::vector", Some(true)),
        ("'[-0.0]'::vector = '[0.0]'::vector", Some(false)),
        ("'[-0.0]'::vector < '[0.0]'::vector", Some(true)),
        ("ARRAY['[2]'::vector] < ARRAY['[10]'::vector]", Some(true)),
        ("NULL::vector < '[1]'::vector", None),
        ("'[1]'::vector = NULL::vector", None),
        ("RoW(1, 2) = (1, 2)", Some(true)),
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        let got = eval_expr(&expr, &row, &mut ctx).unwrap();
        assert_eq!(got, want.map_or(RdbValue::Null, RdbValue::Bool), "{sql}");
    }
    use RdbValue::Numeric as N;
    for (sql, want) in [
        ("+CAST(7 AS int4)", RdbValue::Int4(7)),
        ("+1.5", RdbValue::Float8(1.5)),
        ("+CAST('12.50' AS numeric)", N("12.50".into())),
        ("+CAST('-0.0' AS float8)", RdbValue::Float8(-0.0)),
        ("+NULL", RdbValue::Null),
        ("-CAST('-0.0' AS float8)", RdbValue::Float8(0.0)),
        ("abs(CAST('-0.0' AS float8))", RdbValue::Float8(0.0)),
        ("+'-12.50'::numeric", N("-12.50".into())),
        ("-'12.50'::numeric", N("-12.50".into())),
        ("-'-12.50'::numeric", N("12.50".into())),
        ("abs('-12.50'::numeric)", N("12.50".into())),
        ("abs('12.50'::numeric)", N("12.50".into())),
        ("-'-0.00'::numeric", N("0.00".into())),
        ("abs('-0.00'::numeric)", N("0.00".into())),
        ("-'1.20e+3'::numeric", N("-1.20e+3".into())),
        ("abs('-1.20e-3'::numeric)", N("1.20e-3".into())),
        ("+' -1.20E+3 '::numeric", N("-1.20E+3".into())),
        ("abs(' +1.20E+3 '::numeric)", N("1.20E+3".into())),
        ("-' +0.00 '::numeric", N("0.00".into())),
        ("+'-0.00E+9'::numeric", N("0.00E+9".into())),
        ("-'0.00E+9'::numeric", N("0.00E+9".into())),
        ("-NULL::numeric", RdbValue::Null),
        ("abs(NULL::numeric)", RdbValue::Null),
        ("CAST(1.75 AS integer)", RdbValue::Int4(2)),
        ("(-1.5)::float4::smallint", RdbValue::Int2(-2)),
        (
            "CAST('-9223372036854775808' AS float8)::bigint",
            RdbValue::Int8(i64::MIN),
        ),
        ("9223372036854775806 + 1", RdbValue::Int8(i64::MAX)),
        (
            "CAST('-9223372036854775808' AS int8) % -1",
            RdbValue::Int8(0),
        ),
    ] {
        let expr = crate::sql::parse_expr_str(sql).unwrap();
        assert_eq!(eval_expr(&expr, &row, &mut ctx).unwrap(), want, "{sql}");
    }
    // Borrowed numeric unary normalization, malformed input, and single evaluation.
    for (sql, raw, want) in [
        ("+c", "12.50", Ok(N("12.50".into()))),
        ("+c", "-12.50", Ok(N("-12.50".into()))),
        ("+c", " +12.50 ", Ok(N("12.50".into()))),
        ("+c", " -12.50 ", Ok(N("-12.50".into()))),
        ("+c", "-0.00", Ok(N("0.00".into()))),
        ("-c", "12.50", Ok(N("-12.50".into()))),
        ("-c", "-12.50", Ok(N("12.50".into()))),
        ("abs(c)", "12.50", Ok(N("12.50".into()))),
        ("abs(c)", "-12.50", Ok(N("12.50".into()))),
        ("(+c) IS NULL", "12.50", Ok(RdbValue::Bool(false))),
        ("abs(c) IS NULL", "12.50", Ok(RdbValue::Bool(false))),
        ("+c", "bad", Err("22P02")),
        ("-c", "NaN", Err("22P02")),
        (
            "abs(c)",
            "1e9999999999999999999999999999999999999999",
            Err("22P02"),
        ),
    ] {
        let (expr, vals) = (crate::sql::parse_expr_str(sql).unwrap(), [N(raw.into())]);
        let r = EvalRow {
            columns: &cols,
            values: &vals,
        };
        let got = eval_expr(&expr, &r, &mut ctx);
        match want {
            Ok(w) => {
                assert_eq!(got.unwrap(), w, "{sql} {raw}");
                hits.set(0);
                let nh = |e: &Expr| {
                    matches!(e, Expr::Column { name, .. } if name == "c").then(|| {
                        hits.set(hits.get() + 1);
                        N(raw.into())
                    })
                };
                let b =
                    eval_expr_with_agg(&expr, &r, &mut ctx, Some(&nh), &mut |_, _| unreachable!());
                assert_eq!((b.unwrap(), hits.get()), (w, 1), "count {sql} {raw}");
            }
            Err(code) => {
                let err = got.unwrap_err();
                let msg = format!("invalid input syntax for type numeric: \"{raw}\"");
                assert_eq!((err.sqlstate(), err.message.as_str()), (code, msg.as_str()));
            }
        }
    }
    // Hash/equality contract and collision controls for SQL grouping/DISTINCT keys.
    use std::hash::{BuildHasher, Hasher};
    let (rs, n) = (std::collections::hash_map::RandomState::new(), |s: &str| {
        N(s.into())
    });
    let kh = |v: &RdbValue| {
        let mut h = rs.build_hasher();
        cast::hash_sql_key(v, &mut h);
        h.finish()
    };
    for (a, b, eq) in [
        (n("1.0"), n("1.00"), true),
        (n("1.20e+3"), n("1200"), true),
        (n("-0"), n("0.00"), true),
        (n("1e999"), n("10e998"), true),
        (n("102.0"), n("102"), true),
        (
            RdbValue::Array(vec![n("1.0")]),
            RdbValue::Array(vec![n("1.00")]),
            true,
        ),
        (n("9007199254740992"), n("9007199254740993"), false),
        (n("102"), n("1002"), false),
        (n("NaN"), n("nan"), false),
        (n("1.0"), RdbValue::Text("1.0".into()), false),
        (RdbValue::Float8(-0.0), RdbValue::Float8(0.0), false),
    ] {
        assert_eq!(cast::sql_key_eq(&a, &b), eq, "{a:?} vs {b:?}");
        if eq {
            assert_eq!(kh(&a), kh(&b), "hash {a:?} vs {b:?}");
        }
    }
    // Float -> integer casts: round ties-to-even, 22003 on nonfinite/out-of-range.
    use contracts::rdb::{RdbColumnType as T, RdbErrorCode as E, RdbValue as V};
    let s = E::NumericValueOutOfRange.sqlstate();
    assert_eq!(
        (s, E::from_sqlstate(s)),
        ("22003", Some(E::NumericValueOutOfRange))
    );
    let (p63, m63, f32_63) = (2.0f64.powi(63), -(2.0f64.powi(63)), 2.0f32.powi(63));
    let (vn, v1, v2) = (&T::Vector(None), &T::Vector(Some(1)), &T::Vector(Some(2)));
    for (v, t, want) in [
        (V::Float8(-1.75), &T::Int4, Ok(V::Int4(-2))),
        (V::Float4(1.75), &T::Int2, Ok(V::Int2(2))),
        (V::Float4(-1.75), &T::Int2, Ok(V::Int2(-2))),
        (V::Float8(0.5), &T::Int8, Ok(V::Int8(0))),
        (V::Float8(-0.5), &T::Int8, Ok(V::Int8(0))),
        (V::Float8(1.5), &T::Int8, Ok(V::Int8(2))),
        (V::Float8(2.5), &T::Int8, Ok(V::Int8(2))),
        (V::Float8(-2.5), &T::Int8, Ok(V::Int8(-2))),
        (V::Float8(32767.5), &T::Int2, Err("22003")),
        (V::Float4(32767.5), &T::Int2, Err("22003")),
        (V::Float8(-32768.5), &T::Int2, Ok(V::Int2(-32768))),
        (V::Float8(-32768.6), &T::Int2, Err("22003")),
        (V::Float8(2147483647.5), &T::Int4, Err("22003")),
        (V::Float8(-2147483648.5), &T::Int4, Ok(V::Int4(-2147483648))),
        (V::Float4(2.0f32.powi(31)), &T::Int4, Err("22003")),
        (V::Float4(-f32_63), &T::Int8, Ok(V::Int8(i64::MIN))),
        (V::Float8(m63 - 2048.0), &T::Int8, Err("22003")),
        (
            V::Float8(p63 - 1024.0),
            &T::Int8,
            Ok(V::Int8(i64::MAX - 1023)),
        ),
        (V::Float4(f32_63), &T::Int8, Err("22003")),
        (V::Float4(f32::NAN), &T::Int2, Err("22003")),
        (V::Float8(f64::INFINITY), &T::Int8, Err("22003")),
        (V::Float4(f32::NEG_INFINITY), &T::Int8, Err("22003")),
        (V::Null, &T::Int8, Ok(V::Null)),
        (V::Int4(32768), &T::Int2, Err("22003")),
        (V::Numeric("2".into()), &T::Int4, Ok(V::Int4(2))),
        (V::Text("1.75".into()), &T::Int4, Err("22P02")),
        (V::Array(vec![]), vn, Err("22P02")),
        (V::Vector(vec![]), vn, Err("22P02")),
        (V::Array(vec![V::Float8(f64::NAN)]), v1, Err("22P02")),
        (V::Vector(vec![f32::NAN]), v1, Err("22P02")),
        (V::Array(vec![V::Float4(f32::INFINITY)]), v1, Err("22P02")),
        (V::Vector(vec![f32::NEG_INFINITY]), v1, Err("22P02")),
        (V::Array(vec![V::Text("inf".into())]), vn, Err("22P02")),
        (V::Array(vec![V::Float8(1e100)]), v1, Err("22003")),
        (V::Array(vec![V::Text("1e400".into())]), vn, Err("22003")),
        (V::Array(vec![V::Numeric("1e400".into())]), vn, Err("22003")),
        (V::Array(vec![V::Bool(true)]), vn, Err("42804")),
        (
            V::Array(vec![V::Int4(1), V::Float8(1e-100)]),
            v2,
            Ok(V::Vector(vec![1.0, 0.0])),
        ),
        (
            V::Array(vec![V::Float8(f32::MAX as f64)]),
            v1,
            Ok(V::Vector(vec![f32::MAX])),
        ),
        (
            V::Vector(vec![1.0, -2.5]),
            v2,
            Ok(V::Vector(vec![1.0, -2.5])),
        ),
        (V::Text("[1, 2]".into()), v2, Ok(V::Vector(vec![1.0, 2.0]))),
        (V::Vector(vec![1.0, 2.0]), &T::Vector(Some(3)), Err("22P02")),
    ] {
        assert_eq!(
            cast::cast_value(&v, t).map_err(|e| e.sqlstate()),
            want,
            "cast({v:?}, {t:?})"
        );
    }
    // ColumnIndex parity with resolve_column_index (duplicates, aliases, ASCII/UTF-8 case).
    let mut cols = vec![
        (None, "dup".into()),
        (Some("T".into()), "dup".into()),
        (Some("t".into()), "DUP".into()),
        (Some("a".into()), "café".into()),
        (Some("b".into()), "cafÉ".into()),
        (Some("b".into()), "shared".into()),
        (Some("a".into()), "shared".into()),
    ];
    cols.extend((0..24).map(|i| (Some("W".into()), format!("Col_{i}"))));
    let qs = [
        (None, "DUP"),
        (Some("t"), "dup"),
        (Some("T"), "DUP"),
        (Some("x"), "dup"),
        (None, "shared"),
        (Some("A"), "SHARED"),
        (Some("B"), "shared"),
        (None, "CAFé"),
        (Some("a"), "cafÉ"),
        (Some("B"), "cafÉ"),
        (None, "col_23"),
        (Some("w"), "COL_0"),
        (Some("w"), "col_23"),
        (Some("w"), "missing"),
        (None, "missing"),
    ];
    for w in [0, 4, 15, 16, cols.len()] {
        let mut idx = ColumnIndex::new(&cols[..w]);
        for (t, c) in qs.into_iter().flat_map(|q| [q, q, q]) {
            assert_eq!(idx.resolve(t, c), resolve_column_index(&cols[..w], t, c));
        }
        let defs: Vec<_> = cols[..w]
            .iter()
            .map(|(_, name)| crate::catalog::ColumnDef {
                name: name.clone(),
                col_type: contracts::rdb::RdbColumnType::Int4,
                nullable: true,
                default_sql: None,
                is_serial: false,
                is_identity: false,
                is_primary_key: false,
                is_unique: false,
            })
            .collect();
        let mut tidx = ColumnIndex::for_table(&defs);
        for (t, c) in qs.into_iter().flat_map(|q| [q, q, q]) {
            let want = t
                .is_none()
                .then(|| defs.iter().position(|d| d.name.eq_ignore_ascii_case(c)))
                .flatten();
            assert_eq!(tidx.resolve(t, c), want);
        }
        if w == cols.len() {
            let (l, r): (Vec<_>, Vec<_>) = (0..w as i64)
                .map(|i| (V::Int8(i), V::Int8(100 + i)))
                .unzip();
            let mut eidx = ColumnIndex::for_table(&defs);
            for (la, rr, sql, want) in [
                ("t", &r[..], "DUP", Ok(V::Int8(0))),
                ("t", &r[..], "T.dup", Ok(V::Int8(0))),
                ("t", &r[..], "ExClUdEd.DUP", Ok(V::Int8(100))),
                ("t", &r[..], "excluded.col_23", Ok(V::Int8(130))),
                (
                    "t",
                    &r[..],
                    "CASE WHEN TRUE THEN excluded.col_0 ELSE excluded.missing END",
                    Ok(V::Int8(107)),
                ),
                (
                    "t",
                    &r[..],
                    "CASE WHEN FALSE THEN excluded.col_0 ELSE excluded.missing END",
                    Err("42703"),
                ),
                ("t", &r[..], "other.dup", Err("42703")),
                ("t", &r[..], "excluded.missing", Err("42703")),
                ("t", &r[..], "'100' LIKE excluded.dup", Ok(V::Bool(true))),
                ("EXCLUDED", &r[..], "excluded.dup", Ok(V::Int8(100))),
                ("t", &[][..], "excluded.dup", Err("42703")),
            ] {
                let e = crate::sql::parse_expr_str(sql).unwrap();
                let got = eval_expr_aliased(&e, &mut eidx, la, "excluded", &l, rr, &mut ctx);
                assert_eq!(got.map_err(|e| e.sqlstate()), want, "{sql}");
            }
        }
    }
}
