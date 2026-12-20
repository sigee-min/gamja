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
                    e.sqlstate() == "42601" && e.message.contains("invalid CSV COPY delimiter"),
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
