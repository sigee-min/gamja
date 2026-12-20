//! `COPY ... FROM STDIN` and bounded streaming `COPY ... TO STDOUT` execution.

mod csv;
mod text;
mod wire;

use crate::{
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::{CopyFormat, Expr, InsertStmt},
};
use contracts::rdb::{
    RdbCommandTag, RdbCopyOutResp, RdbError, RdbQueryResult, RdbResult, RdbValue,
};
use std::ops::ControlFlow;

fn format_spec(format: CopyFormat) -> &'static wire::FormatSpec {
    match format {
        CopyFormat::Csv => &csv::SPEC,
        CopyFormat::Text => &text::SPEC,
    }
}

impl RdbEngine {
    pub(in crate::exec) async fn exec_copy_in(
        &self,
        session: &StatementSession<'_>,
        schema: Option<String>,
        table: String,
        columns: Option<Vec<String>>,
        format: CopyFormat,
        delimiter: char,
        header: bool,
        payload: &[u8],
    ) -> RdbResult<RdbQueryResult> {
        let text = std::str::from_utf8(payload)
            .map_err(|_| RdbError::invalid_text_rep("COPY payload must be valid UTF-8"))?;
        let mut rows = Vec::new();
        let mut skip_header = header;
        wire::decode_records(text, delimiter, format_spec(format), |fields| {
            session.check_timeout()?;
            if skip_header {
                skip_header = false;
                return Ok(());
            }
            rows.push(
                fields
                    .into_iter()
                    .map(|f| Expr::Literal(f.map_or(RdbValue::Null, RdbValue::Text)))
                    .collect(),
            );
            Ok(())
        })?;
        let insert = InsertStmt {
            schema,
            table,
            columns,
            rows,
            on_conflict: None,
            returning: Vec::new(),
        };
        let mut res = self
            .exec_write(session, crate::sql::Statement::Insert(insert), &[])
            .await?;
        res.command_tag = RdbCommandTag::Copy(res.rows_affected);
        Ok(res)
    }

    pub(in crate::exec) fn exec_copy_out(
        &self,
        session: &StatementSession<'_>,
        schema: Option<String>,
        table: String,
        columns: Option<Vec<String>>,
        format: CopyFormat,
        delimiter: char,
        header: bool,
    ) -> RdbResult<RdbCopyOutResp> {
        let (db, tbl, _) = self.resolve_table_and_indexes(session, schema.as_deref(), &table)?;
        let col_indices: Vec<usize> = match columns {
            Some(names) => {
                super::resolve_unique_target_slots(&tbl, names.iter().map(String::as_str), "COPY")?
            }
            None => (0..tbl.columns.len()).collect(),
        };
        let mut out = Vec::new();
        let mut writer = wire::BoundedWriter::new(
            &mut out,
            delimiter,
            self.config.max_copy_out_bytes,
            format_spec(format),
        );
        let mut rows_exported = 0u64;
        if header {
            writer.write_record(col_indices.iter().map(|&i| Some(&tbl.columns[i].name)))?;
        }
        self.visit_table_rows_stream(
            session,
            session.tx_id,
            &db,
            &tbl,
            session.as_of,
            |_, vals| {
                writer.write_record(col_indices.iter().map(|&i| vals[i].to_pg_text_cow()))?;
                rows_exported += 1;
                Ok(ControlFlow::Continue(()))
            },
        )?;
        Ok(RdbCopyOutResp {
            payload: out,
            rows_exported,
        })
    }
}

#[cfg(test)]
mod tests {
    mod parser {
        use crate::sql::{
            Statement,
            ast::CopyFormat::{self, Csv, Text},
            parse_sql,
        };
        use contracts::rdb::RdbErrorCode;

        fn copy_opts(sql: &str) -> (CopyFormat, char, bool) {
            match parse_sql(sql).expect(sql) {
                Statement::Copy {
                    format,
                    delimiter,
                    header,
                    ..
                } => (format, delimiter, header),
                other => panic!("expected COPY statement, got {other:?}"),
            }
        }

        #[test]
        fn copy_parser_preserves_format_and_delimiter_order() {
            for (sql, expected) in [
                ("COPY t FROM STDIN", (Text, '\t', false)),
                ("COPY t TO STDOUT", (Text, '\t', false)),
                ("COPY t FROM STDIN WITH (FORMAT csv)", (Csv, ',', false)),
                ("COPY t TO STDOUT WITH (FORMAT csv)", (Csv, ',', false)),
                ("COPY t TO STDOUT WITH (CSV, HEADER)", (Csv, ',', true)),
                (
                    "COPY t FROM STDIN WITH (HEADER FALSE, FORMAT csv)",
                    (Csv, ',', false),
                ),
                ("COPY t TO STDOUT WITH CSV HEADER", (Csv, ',', true)),
                (
                    "COPY t TO STDOUT WITH (DELIMITER '|', FORMAT csv)",
                    (Csv, '|', false),
                ),
                (
                    "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '|')",
                    (Csv, '|', false),
                ),
                (
                    "COPY t FROM STDIN WITH (DELIMITER '§', FORMAT csv)",
                    (Csv, '§', false),
                ),
                (
                    "COPY t TO STDOUT WITH (DELIMITER ',', FORMAT text)",
                    (Text, ',', false),
                ),
                (
                    "COPY t TO STDOUT WITH (FORMAT text, DELIMITER ',')",
                    (Text, ',', false),
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '§')",
                    (Text, '§', false),
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '|')",
                    (Text, '|', false),
                ),
                (
                    "COPY t FROM STDIN WITH (DELIMITER '\"', FORMAT text)",
                    (Text, '"', false),
                ),
                ("COPY t FROM STDIN DELIMITER ';'", (Text, ';', false)),
                ("COPY t TO STDOUT DELIMITER ';'", (Text, ';', false)),
            ] {
                assert_eq!(copy_opts(sql), expected, "{sql}");
            }
            for (delim_lit, expected) in [("'t'", 't'), ("'n'", 'n'), ("'r'", 'r'), ("'.'", '.')] {
                for opts in [
                    format!("WITH (FORMAT csv, DELIMITER {delim_lit})"),
                    format!("WITH (DELIMITER {delim_lit}, FORMAT csv)"),
                ] {
                    let sql = format!("COPY t FROM STDIN {opts}");
                    assert_eq!(copy_opts(&sql), (Csv, expected, false), "{sql}");
                }
            }
            assert_eq!(
                parse_sql("COPY t TO STDOUT WITH (FORMAT binary)")
                    .unwrap_err()
                    .code,
                RdbErrorCode::FeatureNotSupported
            );
            for dir in ["FROM STDIN", "TO STDOUT"] {
                for lit in [r"'\'", "E'\\\\'", "'N'", "'\"'", "E'\\n'", "E'\\r'"] {
                    for o in [
                        format!("FORMAT csv, DELIMITER {lit}"),
                        format!("DELIMITER {lit}, FORMAT csv"),
                    ] {
                        let sql = format!("COPY t {dir} WITH ({o})");
                        let e = parse_sql(&sql).expect_err(&sql);
                        assert!(
                            e.sqlstate() == "42601"
                                && e.message.contains("invalid CSV COPY delimiter"),
                            "{sql}: {}",
                            e.message
                        );
                    }
                }
            }
            for dir in ["FROM STDIN", "TO STDOUT"] {
                for opts in [
                    "WITH (DELIMITER '')",
                    "WITH (DELIMITER '||')",
                    "WITH (DELIMITER 7)",
                    "WITH (DELIMITER NULL)",
                    "WITH (DELIMITER)",
                    "WITH (DELIMITER , FORMAT csv)",
                    "WITH (FORMAT csv, DELIMITER '')",
                    "WITH (FORMAT csv, DELIMITER '||')",
                    "WITH (FORMAT csv, DELIMITER 7)",
                    "WITH (DELIMITER '', FORMAT csv)",
                    "WITH (DELIMITER '||', FORMAT csv)",
                    "WITH (DELIMITER 7, FORMAT csv)",
                    "WITH (FORMAT text, DELIMITER '')",
                    "WITH (FORMAT text, DELIMITER '||')",
                    "WITH (DELIMITER '', FORMAT text)",
                    "WITH (DELIMITER '||', FORMAT text)",
                    "WITH (DELIMITER 7, FORMAT text)",
                    "DELIMITER ''",
                    "DELIMITER '||'",
                    "DELIMITER 7",
                    "WITH (FORMAT csv, FORMAT text)",
                    "WITH (CSV, FORMAT text)",
                    "WITH (FORMAT csv, CSV)",
                    "WITH (DELIMITER '|', DELIMITER ';')",
                    "WITH (DELIMITER 't', FORMAT text, DELIMITER ',')",
                    "WITH (HEADER TRUE, HEADER FALSE)",
                    "WITH (HEADER FALSE, HEADER TRUE)",
                    "WITH (HEADER, HEADER)",
                    "WITH (, FORMAT csv)",
                    "WITH (FORMAT csv,, HEADER)",
                    "WITH (FORMAT csv,)",
                    "WITH ()",
                    "WITH (FORMAT csv HEADER)",
                    "DELIMITER ';' DELIMITER '|'",
                    "WITH CSV, HEADER",
                ] {
                    let sql = format!("COPY t {dir} {opts}");
                    assert_eq!(
                        parse_sql(&sql).expect_err(&sql).code,
                        RdbErrorCode::SyntaxError,
                        "input: {sql}"
                    );
                }
                let sql = format!("COPY t () {dir}");
                assert_eq!(
                    parse_sql(&sql).expect_err(&sql).sqlstate(),
                    "42601",
                    "{sql}"
                );
                for delim_lit in [
                    r"'\'", "'\n'", "'\r'", "E'\\n'", "E'\\r'", "'t'", "'n'", "'r'", "'N'", "'.'",
                ] {
                    for opts in [
                        format!("WITH (FORMAT text, DELIMITER {delim_lit})"),
                        format!("WITH (DELIMITER {delim_lit}, FORMAT text)"),
                        format!("WITH (DELIMITER {delim_lit})"),
                        format!("DELIMITER {delim_lit}"),
                    ] {
                        let sql = format!("COPY t {dir} {opts}");
                        let err = parse_sql(&sql).expect_err(&sql);
                        assert_eq!(err.code, RdbErrorCode::SyntaxError, "input: {sql}");
                        assert!(
                            err.message.contains("invalid text COPY delimiter"),
                            "input: {sql}, message: {}",
                            err.message
                        );
                    }
                }
            }
        }
    }

    mod codecs {
        use super::super::{csv, text, wire};
        use contracts::rdb::{RdbErrorCode, RdbResult, RdbValue};

        fn encode<S: AsRef<str>>(
            spec: &wire::FormatSpec,
            delimiter: char,
            fields: impl IntoIterator<Item = Option<S>>,
            max_bytes: usize,
        ) -> RdbResult<Vec<u8>> {
            let mut out = Vec::new();
            wire::BoundedWriter::new(&mut out, delimiter, max_bytes, spec).write_record(fields)?;
            Ok(out)
        }

        fn decode(
            spec: &wire::FormatSpec,
            input: &str,
            delimiter: char,
        ) -> RdbResult<Vec<Vec<Option<String>>>> {
            let mut rows = Vec::new();
            wire::decode_records(input, delimiter, spec, |r| {
                rows.push(r);
                Ok(())
            })?;
            Ok(rows)
        }

        fn own(row: &[Option<&str>]) -> Vec<Option<String>> {
            row.iter().map(|v| v.map(str::to_owned)).collect()
        }

        #[test]
        fn csv_codec_round_trips_special_markers_and_rejects_malformed() {
            let row = [None, Some("\\N"), Some("\\."), Some("")];
            let out = encode(&csv::SPEC, ',', row, 1024).unwrap();
            assert_eq!(out, b"\\N,\"\\N\",\"\\.\",\"\"\n");
            let wire = std::str::from_utf8(&out).unwrap();
            assert_eq!(decode(&csv::SPEC, wire, ',').unwrap(), [own(&row)]);

            let empty = encode(&csv::SPEC, ',', [Some("")], 1024).unwrap();
            assert_eq!(
                decode(&csv::SPEC, std::str::from_utf8(&empty).unwrap(), ',').unwrap(),
                vec![vec![Some(String::new())]]
            );

            for (input, exp) in [
                ("1\n\\.\n2\n", &[&[Some("1")][..]][..]),
                ("1\r\n\\.\r\n2\r\n", &[&[Some("1")]]),
                (
                    "1\n\n2\r\n\r\n3\n",
                    &[&[Some("1")], &[Some("2")], &[Some("3")]],
                ),
                ("1\n\\.\n\"unterminated", &[&[Some("1")]]),
                ("1\r\n\\.\r\n\"unterminated", &[&[Some("1")]]),
                ("1\n\\.", &[&[Some("1")]]),
                ("\"\\.\"\n1\n", &[&[Some("\\.")], &[Some("1")]]),
                ("\"a\n\\.\nb\"\n\\.\n2\n", &[&[Some("a\n\\.\nb")]]),
                ("\\.,a\n\\.\n2\n", &[&[Some("\\."), Some("a")]]),
            ] {
                let got = decode(&csv::SPEC, input, ',').unwrap();
                let exp: Vec<_> = exp.iter().map(|r| own(r)).collect();
                assert_eq!(got, exp, "input: {input:?}");
            }

            for bad in ["\"unterminated", "a\"b,c\n", "\"a\"x,c\n"] {
                let err = decode(&csv::SPEC, bad, ',').unwrap_err();
                assert_eq!(
                    err.code,
                    RdbErrorCode::InvalidTextRepresentation,
                    "input: {bad:?}"
                );
            }
        }

        #[test]
        fn csv_encoder_enforces_byte_cap_on_escaped_output() {
            // Raw "a\"b\n" is 4 bytes, but escaped "\"a\"\"b\"\n" is 7 bytes.
            assert_eq!(
                encode(&csv::SPEC, ',', [Some("a\"b")], 6).unwrap_err().code,
                RdbErrorCode::OutOfMemory
            );
            assert_eq!(
                encode(&csv::SPEC, ',', [Some("a\"b")], 7).unwrap(),
                b"\"a\"\"b\"\n"
            );

            // Resident strings borrow without allocating; Text format honors cap and NULL marker.
            let vals = [
                RdbValue::Bool(true),
                RdbValue::Text("a\"b".into()),
                RdbValue::Numeric("42.5".into()),
                RdbValue::Jsonb("{\"k\":1}".into()),
                RdbValue::Null,
            ];
            for v in &vals[..4] {
                assert!(matches!(
                    v.to_pg_text_cow(),
                    Some(std::borrow::Cow::Borrowed(_))
                ));
                assert_eq!(v.to_pg_text_cow().as_deref(), v.to_pg_text().as_deref());
            }
            let expected = b"t\ta\"b\t42.5\t{\"k\":1}\t\\N\n";
            let fields = || vals.iter().map(RdbValue::to_pg_text_cow);
            assert_eq!(
                encode(&text::SPEC, '\t', fields(), expected.len() - 1)
                    .unwrap_err()
                    .code,
                RdbErrorCode::OutOfMemory
            );
            assert_eq!(
                encode(&text::SPEC, '\t', fields(), expected.len()).unwrap(),
                expected
            );
        }

        #[test]
        fn text_codec_round_trips_markers_escapes_and_byte_cap() {
            let dec = |s: &str, d| decode(&text::SPEC, s, d);
            let t_row = [
                None,
                Some("\\N"),
                Some("\\."),
                Some(""),
                Some("a\tb\nc\rd\\e"),
            ];
            let c_row = [Some("a§b"), Some("\\§"), Some("x\ty\nz\rw"), None];
            for (d, r, wire) in [
                (
                    '\t',
                    &t_row[..],
                    "\\N\t\\\\N\t\\\\.\t\ta\\tb\\nc\\rd\\\\e\n",
                ),
                ('§', &c_row[..], "a\\§b§\\\\\\§§x\\ty\\nz\\rw§\\N\n"),
            ] {
                assert_eq!(
                    encode(&text::SPEC, d, r.iter().copied(), 1024).unwrap(),
                    wire.as_bytes()
                );
                assert_eq!(dec(wire, d).unwrap(), [own(r)]);
            }
            assert_eq!(encode(&text::SPEC, '\t', [Some("")], 1024).unwrap(), b"\n");
            assert_eq!(dec("\n\n", '\t').unwrap(), vec![own(&[Some("")]); 2]);
            assert_eq!(
                dec("a\tb\n\\.\nc\td\n", '\t').unwrap(),
                [own(&[Some("a"), Some("b")])]
            );
            assert_eq!(
                dec("\\N\r\n\\\\N\r\n\\.\r\nignored\r\n", '\t').unwrap(),
                [own(&[None]), own(&[Some("\\N")])]
            );
            for (v, d, exp) in [("a\nb", '\t', "a\\nb\n"), ("a§b", '§', "a\\§b\n")] {
                assert_eq!(
                    encode(&text::SPEC, d, [Some(v)], exp.len() - 1)
                        .unwrap_err()
                        .code,
                    RdbErrorCode::OutOfMemory
                );
                assert_eq!(
                    encode(&text::SPEC, d, [Some(v)], exp.len()).unwrap(),
                    exp.as_bytes()
                );
            }
            for bad in ["a\\", "a\\Nb\n", "a\\x\n", "a\\\n", "\\.\tx\n"] {
                assert_eq!(
                    dec(bad, '\t').unwrap_err().code,
                    RdbErrorCode::InvalidTextRepresentation,
                    "{bad:?}"
                );
            }
        }
    }

    mod engine {
        use super::super::RdbEngine;
        use contracts::rdb::{RdbErrorCode, RdbPort, RdbSessionContext, RdbValue};
        use std::sync::Arc;

        #[tokio::test]
        async fn copy_rejects_malformed_delimiter_without_writing_or_emitting() {
            let dir = tempfile::tempdir().unwrap();
            let group =
                volume::device::Group::create_image(dir.path().join("copy-delim.img"), 32 << 20)
                    .unwrap();
            let store = Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
            let slab = Arc::new(contracts_test_support::MemSlab::default());
            let tbl = Arc::new(table::engine::TableEngine::new(
                Arc::clone(&store),
                Arc::clone(&slab) as Arc<dyn contracts::slab::SlabPort>,
            ));
            let platform = contracts::table::PlatformTableClient::new(
                Arc::clone(&tbl) as Arc<dyn contracts::table::TablePort>,
                tbl as Arc<dyn contracts::table::PlatformTableEnsurePort>,
            );
            let engine = RdbEngine::open(
                Arc::new(crate::SingleStoreRouter::new(store)),
                slab as Arc<dyn contracts::slab::SlabPort>,
                platform,
                None,
                crate::RdbConfig::default(),
            );
            let s = RdbSessionContext::default();
            let q = |sql, p| engine.execute_statement_capped(&s, sql, p, None);

            q("CREATE TABLE t (id INT4 PRIMARY KEY, name TEXT)", &[])
                .await
                .unwrap();

            for (sql, payload) in [
                ("COPY t FROM STDIN WITH (FORMAT csv, DELIMITER '')", "1,a\n"),
                ("COPY t FROM STDIN WITH (FORMAT csv, DELIMITER 7)", "2,b\n"),
                (
                    "COPY t FROM STDIN WITH (FORMAT csv, DELIMITER '||')",
                    "3|c\n",
                ),
                (
                    "COPY t FROM STDIN WITH (DELIMITER '', FORMAT text)",
                    "4\td\n",
                ),
                (
                    "COPY t FROM STDIN WITH (DELIMITER 'n', FORMAT text)",
                    "5na\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '\\')",
                    "6\\a\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '.')",
                    "7.a\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 'N')",
                    "8Na\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 't')",
                    "9ta\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 'r')",
                    "10ra\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER E'\\n')",
                    "11\na\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT text, DELIMITER E'\\r')",
                    "12\ra\n",
                ),
                (
                    "COPY t FROM STDIN WITH (FORMAT csv, FORMAT text, HEADER TRUE, HEADER FALSE)",
                    "13,a\n",
                ),
            ] {
                assert_eq!(
                    engine
                        .copy_in(&s, sql, payload.as_bytes())
                        .await
                        .unwrap_err()
                        .code,
                    RdbErrorCode::SyntaxError,
                    "input: {sql}"
                );
            }
            for lit in ["'N'", r"'\'", "E'\\\\'"] {
                for o in [
                    format!("FORMAT csv, DELIMITER {lit}"),
                    format!("DELIMITER {lit}, FORMAT csv"),
                ] {
                    let sql = format!("COPY t FROM STDIN WITH ({o})");
                    let e = engine.copy_in(&s, &sql, b"1N\\N\n").await.unwrap_err();
                    assert!(
                        e.sqlstate() == "42601" && e.message.contains("invalid CSV COPY delimiter"),
                        "{sql}: {}",
                        e.message
                    );
                }
            }
            for (sql, payload) in [
                ("COPY t FROM STDIN WITH (FORMAT csv)", "1,a\n\"unterminated"),
                ("COPY t FROM STDIN WITH (FORMAT text)", "1\tok\n2\tbad\\x\n"),
            ] {
                assert_eq!(
                    engine
                        .copy_in(&s, sql, payload.as_bytes())
                        .await
                        .unwrap_err()
                        .code,
                    RdbErrorCode::InvalidTextRepresentation,
                    "input: {sql}"
                );
            }
            for populated in [false, true] {
                if populated {
                    assert_eq!(
                        engine
                            .copy_in(&s, "COPY t FROM STDIN WITH (FORMAT csv)", b"1,a\n")
                            .await
                            .unwrap()
                            .rows_affected,
                        1
                    );
                }
                for (sql, payload, state) in [
                    ("COPY t () FROM STDIN", Some(""), "42601"),
                    ("COPY t (id, id) FROM STDIN", Some("2,2\n"), "42601"),
                    ("COPY t (id, \"ID\") FROM STDIN", Some("2,2\n"), "42601"),
                    ("COPY t (id, nope) FROM STDIN", Some("2,x\n"), "42703"),
                    ("COPY t () TO STDOUT", None, "42601"),
                    ("COPY t () TO STDOUT WITH (HEADER)", None, "42601"),
                    ("COPY t (id, id) TO STDOUT", None, "42601"),
                    ("COPY t (id, \"ID\") TO STDOUT WITH (HEADER)", None, "42601"),
                    ("COPY t (nope) TO STDOUT", None, "42703"),
                ] {
                    let e = match payload {
                        Some(p) => engine.copy_in(&s, sql, p.as_bytes()).await.unwrap_err(),
                        None => engine.copy_out(&s, sql).await.unwrap_err(),
                    };
                    assert_eq!(e.sqlstate(), state, "{populated} {sql}");
                }
                let rows = q("SELECT id, name FROM t", &[]).await.unwrap().rows;
                assert_eq!(rows.len(), usize::from(populated));
                assert!(
                    rows.iter()
                        .all(|r| r.values == [RdbValue::Int4(1), RdbValue::Text("a".into())])
                );
            }
            for sql in [
                "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '')",
                "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER 'N')",
                "COPY t TO STDOUT WITH (DELIMITER 'N', FORMAT csv)",
                "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '\\')",
                "COPY t TO STDOUT WITH (DELIMITER '\\', FORMAT csv)",
                "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER E'\\\\')",
                "COPY t TO STDOUT WITH (DELIMITER E'\\\\', FORMAT csv)",
                "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER 7)",
                "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '||')",
                "COPY t TO STDOUT WITH (DELIMITER '||', FORMAT text)",
                "COPY t TO STDOUT WITH (DELIMITER 'n', FORMAT text)",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER '\\')",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER '.')",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER 'N')",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER 't')",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER 'r')",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER E'\\n')",
                "COPY t TO STDOUT WITH (FORMAT text, DELIMITER E'\\r')",
                "COPY t TO STDOUT WITH (CSV, FORMAT text)",
                "COPY t TO STDOUT WITH (FORMAT csv,)",
            ] {
                let e = engine.copy_out(&s, sql).await.unwrap_err();
                assert!(
                    e.sqlstate() == "42601" && e.message.contains("COPY"),
                    "{sql}: {}",
                    e.message
                );
            }
            for (sql, exp) in [
                (
                    "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '|')",
                    &b"1|a\n"[..],
                ),
                (
                    "COPY t (name, id) TO STDOUT WITH (HEADER)",
                    b"name\tid\na\t1\n",
                ),
                (
                    "COPY t (name, id) TO STDOUT WITH (FORMAT csv, HEADER)",
                    b"name,id\na,1\n",
                ),
            ] {
                let ok = engine.copy_out(&s, sql).await.unwrap();
                assert_eq!((ok.rows_exported, ok.payload.as_slice()), (1, exp), "{sql}");
            }

            // Text COPY OUT -> COPY IN preserves markers, escapes, multibyte delimiter, and empty strings.
            let vals = [
                RdbValue::Null,
                RdbValue::Text("\\N".into()),
                RdbValue::Text("\\.".into()),
                RdbValue::Text(String::new()),
                RdbValue::Text("a\tb\nc\rd\\e§f".into()),
            ];
            q("DELETE FROM t", &[]).await.unwrap();
            q(
                "INSERT INTO t VALUES (0,$1),(1,$2),(2,$3),(3,$4),(4,$5)",
                &vals,
            )
            .await
            .unwrap();
            let copy_out = "COPY t TO STDOUT WITH (HEADER, DELIMITER '§')";
            let copy_in = "COPY t FROM STDIN WITH (HEADER, DELIMITER '§')";
            let p = engine.copy_out(&s, copy_out).await.unwrap().payload;
            assert_eq!(
                std::str::from_utf8(&p).unwrap(),
                "id§name\n0§\\N\n1§\\\\N\n2§\\\\.\n3§\n4§a\\tb\\nc\\rd\\\\e\\§f\n"
            );
            q("DELETE FROM t", &[]).await.unwrap();
            let n = engine.copy_in(&s, copy_in, &p).await.unwrap().rows_affected;
            let got = q("SELECT id, name FROM t ORDER BY id", &[]).await.unwrap();
            let got_vals: Vec<_> = got.rows.iter().map(|r| &r.values[1]).collect();
            assert_eq!((n, got_vals), (5, vals.iter().collect()));

            // One-column CSV COPY FROM stops at an unquoted end marker with the exact prefix count.
            q("CREATE TABLE c1 (v TEXT)", &[]).await.unwrap();
            let csv_in = "COPY c1 FROM STDIN WITH (FORMAT csv)";
            for (p, exp) in [
                (b"1\n\\.\n2\n".as_slice(), &["1"][..]),
                (b"1\r\n\\.\r\n\"unterminated".as_slice(), &["1"]),
                (
                    b"\"\\.\"\n\"a\n\\.\nb\"\n\\.".as_slice(),
                    &["\\.", "a\n\\.\nb"],
                ),
            ] {
                q("DELETE FROM c1", &[]).await.unwrap();
                let n = engine.copy_in(&s, csv_in, p).await.unwrap().rows_affected;
                let got = q("SELECT v FROM c1 ORDER BY v", &[]).await.unwrap();
                let vals: Vec<_> = got.rows.iter().map(|r| &r.values[0]).collect();
                let exp: Vec<_> = exp.iter().map(|&v| RdbValue::Text(v.into())).collect();
                assert_eq!((n, vals), (exp.len() as u64, exp.iter().collect()));
            }
            // Safe CSV delimiters round-trip NULL, literal \N, and "" with HEADER.
            let cv = [vals[0].clone(), vals[1].clone(), vals[3].clone()];
            let c1e = [cv[2].clone(), cv[1].clone(), cv[0].clone()];
            for d in [',', 'n', '§'] {
                let o = format!("WITH (FORMAT csv, HEADER, DELIMITER '{d}')");
                let h = if d == 'n' { "\"name\"" } else { "name" };
                let tw = format!("id{d}{h}\n0{d}\\N\n1{d}\"\\N\"\n2{d}\"\"\n");
                for (t, w, e) in [
                    ("t", tw.as_str(), &cv),
                    ("c1", "v\n\\N\n\"\\N\"\n\"\"\n", &c1e),
                ] {
                    let (del, ins, sel) = match t {
                        "t" => (
                            "DELETE FROM t",
                            "INSERT INTO t VALUES (0,$1),(1,$2),(2,$3)",
                            "SELECT name FROM t ORDER BY id",
                        ),
                        _ => (
                            "DELETE FROM c1",
                            "INSERT INTO c1 VALUES ($1),($2),($3)",
                            "SELECT v FROM c1 ORDER BY v",
                        ),
                    };
                    let (os, is) = (
                        format!("COPY {t} TO STDOUT {o}"),
                        format!("COPY {t} FROM STDIN {o}"),
                    );
                    q(del, &[]).await.unwrap();
                    q(ins, &cv).await.unwrap();
                    let p = engine.copy_out(&s, &os).await.unwrap().payload;
                    assert_eq!(p, w.as_bytes(), "{t} {d:?}");
                    q(del, &[]).await.unwrap();
                    let n = engine.copy_in(&s, &is, &p).await.unwrap().rows_affected;
                    let got: Vec<_> = q(sel, &[])
                        .await
                        .unwrap()
                        .rows
                        .into_iter()
                        .map(|r| r.values[0].clone())
                        .collect();
                    assert_eq!((n, got.as_slice()), (3, e.as_slice()), "{t} {d:?}");
                }
            }
        }
    }
}
