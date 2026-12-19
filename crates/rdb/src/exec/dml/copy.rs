//! `COPY ... FROM STDIN` and bounded streaming `COPY ... TO STDOUT` execution.

use crate::{
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::{CopyFormat, Expr, InsertStmt},
};
use contracts::rdb::{
    RdbCommandTag, RdbCopyOutResp, RdbError, RdbQueryResult, RdbResult, RdbValue,
};
use std::ops::ControlFlow;

const NULL_MARKER: &str = "\\N";
const END_OF_COPY_MARKER: &str = "\\.";

fn needs_csv_quoting(value: &str, delimiter: char) -> bool {
    value.is_empty()
        || value == NULL_MARKER
        || value == END_OF_COPY_MARKER
        || value.contains([delimiter, '"', '\n', '\r'])
}

fn push_checked(out: &mut Vec<u8>, bytes: &[u8], max_bytes: usize) -> RdbResult<()> {
    if out.len().saturating_add(bytes.len()) > max_bytes {
        return Err(RdbError::out_of_memory(format!(
            "COPY TO STDOUT export buffer exceeded {max_bytes} byte ceiling"
        )));
    }
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_escaped_text(
    out: &mut Vec<u8>,
    value: &str,
    delimiter: char,
    delim_bytes: &[u8],
    max_bytes: usize,
) -> RdbResult<()> {
    let mut start = 0;
    for (idx, ch) in value.char_indices() {
        let escaped: Option<&[u8]> = match ch {
            '\\' => Some(b"\\\\"),
            '\t' => Some(b"\\t"),
            '\n' => Some(b"\\n"),
            '\r' => Some(b"\\r"),
            c if c == delimiter => None,
            _ => continue,
        };
        if idx > start {
            push_checked(out, &value.as_bytes()[start..idx], max_bytes)?;
        }
        match escaped {
            Some(bytes) => push_checked(out, bytes, max_bytes)?,
            None => {
                push_checked(out, b"\\", max_bytes)?;
                push_checked(out, delim_bytes, max_bytes)?;
            }
        }
        start = idx + ch.len_utf8();
    }
    if start < value.len() {
        push_checked(out, &value.as_bytes()[start..], max_bytes)?;
    }
    Ok(())
}

fn encode_copy_record<S: AsRef<str>>(
    format: CopyFormat,
    out: &mut Vec<u8>,
    fields: impl IntoIterator<Item = Option<S>>,
    delimiter: char,
    max_bytes: usize,
) -> RdbResult<()> {
    let mut delim_buf = [0u8; 4];
    let delim = delimiter.encode_utf8(&mut delim_buf).as_bytes();
    for (idx, field) in fields.into_iter().enumerate() {
        if idx > 0 {
            push_checked(out, delim, max_bytes)?;
        }
        match (format, field.as_ref().map(AsRef::as_ref)) {
            (_, None) => push_checked(out, NULL_MARKER.as_bytes(), max_bytes)?,
            (CopyFormat::Csv, Some(value)) if needs_csv_quoting(value, delimiter) => {
                push_checked(out, b"\"", max_bytes)?;
                for (i, part) in value.split('"').enumerate() {
                    if i > 0 {
                        push_checked(out, b"\"\"", max_bytes)?;
                    }
                    push_checked(out, part.as_bytes(), max_bytes)?;
                }
                push_checked(out, b"\"", max_bytes)?;
            }
            (CopyFormat::Csv, Some(value)) => push_checked(out, value.as_bytes(), max_bytes)?,
            (CopyFormat::Text, Some(value)) => {
                push_escaped_text(out, value, delimiter, delim, max_bytes)?
            }
        }
    }
    push_checked(out, b"\n", max_bytes)
}

fn decode_csv_records(
    text: &str,
    delimiter: char,
    mut on_record: impl FnMut(Vec<Option<String>>) -> RdbResult<()>,
) -> RdbResult<()> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let line_end = match bytes[pos] {
            b'\n' => Some(pos + 1),
            b'\r' if bytes.get(pos + 1) == Some(&b'\n') => Some(pos + 2),
            _ => None,
        };
        if let Some(next_pos) = line_end {
            pos = next_pos;
            continue;
        }
        if text[pos..].starts_with(END_OF_COPY_MARKER) {
            let after = pos + END_OF_COPY_MARKER.len();
            if after == bytes.len() {
                break;
            }
            if bytes[after] == b'\n' {
                pos = after + 1;
                continue;
            }
            if bytes[after] == b'\r' && bytes.get(after + 1) == Some(&b'\n') {
                pos = after + 2;
                continue;
            }
        }

        let mut fields = Vec::new();
        loop {
            if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
                let mut value = String::new();
                let mut closed = false;
                while let Some(ch) = text[pos..].chars().next() {
                    pos += ch.len_utf8();
                    if ch == '"' {
                        if bytes.get(pos) == Some(&b'"') {
                            pos += 1;
                            value.push('"');
                        } else {
                            closed = true;
                            break;
                        }
                    } else {
                        value.push(ch);
                    }
                }
                if !closed {
                    return Err(RdbError::invalid_text_rep("unterminated CSV quoted field"));
                }
                fields.push(Some(value));
                if pos == bytes.len() {
                    break;
                }
                let next = text[pos..].chars().next().unwrap_or('\0');
                if next == delimiter {
                    pos += next.len_utf8();
                    continue;
                }
                if next == '\n' {
                    pos += 1;
                    break;
                }
                if next == '\r' && bytes.get(pos + 1) == Some(&b'\n') {
                    pos += 2;
                    break;
                }
                return Err(RdbError::invalid_text_rep(
                    "unexpected character after closing quote in CSV field",
                ));
            }

            let start = pos;
            let mut term = None;
            while let Some(ch) = text[pos..].chars().next() {
                if ch == '"' {
                    return Err(RdbError::invalid_text_rep(
                        "unexpected quote in unquoted CSV field",
                    ));
                }
                if ch == delimiter {
                    term = Some((pos, pos + ch.len_utf8(), true));
                    break;
                }
                if ch == '\n' {
                    term = Some((pos, pos + 1, false));
                    break;
                }
                if ch == '\r' && bytes.get(pos + 1) == Some(&b'\n') {
                    term = Some((pos, pos + 2, false));
                    break;
                }
                pos += ch.len_utf8();
            }
            let (end, next_pos, more) = term.unwrap_or((pos, pos, false));
            let raw = &text[start..end];
            fields.push((raw != NULL_MARKER).then(|| raw.to_owned()));
            pos = next_pos;
            if !more {
                break;
            }
        }
        on_record(fields)?;
    }
    Ok(())
}

fn decode_text_records(
    text: &str,
    delimiter: char,
    mut on_record: impl FnMut(Vec<Option<String>>) -> RdbResult<()>,
) -> RdbResult<()> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if text[pos..].starts_with(END_OF_COPY_MARKER) {
            let after = pos + END_OF_COPY_MARKER.len();
            if after == bytes.len()
                || bytes[after] == b'\n'
                || (bytes[after] == b'\r' && bytes.get(after + 1) == Some(&b'\n'))
            {
                break;
            }
        }

        let mut fields = Vec::new();
        loop {
            if let Some(rest) = text[pos..].strip_prefix(NULL_MARKER) {
                if rest.is_empty() {
                    fields.push(None);
                    pos = bytes.len();
                    break;
                }
                if let Some(after) = rest.strip_prefix(delimiter) {
                    fields.push(None);
                    pos = bytes.len() - after.len();
                    continue;
                }
                if let Some(after) = rest
                    .strip_prefix('\n')
                    .or_else(|| rest.strip_prefix("\r\n"))
                {
                    fields.push(None);
                    pos = bytes.len() - after.len();
                    break;
                }
            }

            let mut span_start = pos;
            let mut value: Option<String> = None;
            let (end, next_pos, more) = loop {
                let Some(ch) = text[pos..].chars().next() else {
                    break (pos, pos, false);
                };
                if ch == delimiter {
                    break (pos, pos + ch.len_utf8(), true);
                }
                if ch == '\n' {
                    break (pos, pos + 1, false);
                }
                if ch == '\r' && bytes.get(pos + 1) == Some(&b'\n') {
                    break (pos, pos + 2, false);
                }
                if ch == '\\' {
                    let buf = value.get_or_insert_with(String::new);
                    buf.push_str(&text[span_start..pos]);
                    pos += 1;
                    let Some(esc) = text[pos..].chars().next() else {
                        return Err(RdbError::invalid_text_rep(
                            "unterminated escape sequence in COPY text field",
                        ));
                    };
                    let decoded = match esc {
                        '\\' => '\\',
                        't' => '\t',
                        'n' => '\n',
                        'r' => '\r',
                        c if c == delimiter => c,
                        _ => {
                            return Err(RdbError::invalid_text_rep(format!(
                                "invalid escape sequence '\\{esc}' in COPY text field"
                            )));
                        }
                    };
                    buf.push(decoded);
                    pos += esc.len_utf8();
                    span_start = pos;
                    continue;
                }
                pos += ch.len_utf8();
            };
            let field = match value {
                Some(mut buf) => {
                    buf.push_str(&text[span_start..end]);
                    buf
                }
                None => text[span_start..end].to_owned(),
            };
            fields.push(Some(field));
            pos = next_pos;
            if !more {
                break;
            }
        }
        on_record(fields)?;
    }
    Ok(())
}

impl RdbEngine {
    #[allow(clippy::too_many_arguments)]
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
        let collect_row = |fields: Vec<Option<String>>| -> RdbResult<()> {
            session.check_timeout()?;
            if skip_header {
                skip_header = false;
                return Ok(());
            }
            rows.push(
                fields
                    .into_iter()
                    .map(|field| match field {
                        None => Expr::Literal(RdbValue::Null),
                        Some(value) => Expr::Literal(RdbValue::Text(value)),
                    })
                    .collect(),
            );
            Ok(())
        };
        match format {
            CopyFormat::Csv => decode_csv_records(text, delimiter, collect_row)?,
            CopyFormat::Text => decode_text_records(text, delimiter, collect_row)?,
        }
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

    #[allow(clippy::too_many_arguments)]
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
            Some(names) => names
                .iter()
                .map(|n| {
                    tbl.column_index(n).ok_or_else(|| {
                        RdbError::undefined_column(format!("column \"{n}\" does not exist"))
                    })
                })
                .collect::<RdbResult<Vec<_>>>()?,
            None => (0..tbl.columns.len()).collect(),
        };
        let max_bytes = self.config.max_copy_out_bytes;
        let mut out: Vec<u8> = Vec::new();
        let mut rows_exported = 0u64;
        if header {
            encode_copy_record(
                format,
                &mut out,
                col_indices
                    .iter()
                    .map(|&i| Some(tbl.columns[i].name.as_str())),
                delimiter,
                max_bytes,
            )?;
        }
        self.visit_table_rows_stream(
            session,
            session.tx_id,
            &db,
            &tbl,
            session.as_of,
            |_, vals| {
                encode_copy_record(
                    format,
                    &mut out,
                    col_indices.iter().map(|&i| vals[i].to_pg_text_cow()),
                    delimiter,
                    max_bytes,
                )?;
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
    use super::*;
    use crate::sql::{Statement, parse_sql};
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
        assert_eq!(
            copy_opts("COPY t FROM STDIN"),
            (CopyFormat::Text, '\t', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT"),
            (CopyFormat::Text, '\t', false)
        );
        assert_eq!(
            copy_opts("COPY t FROM STDIN WITH (FORMAT csv)"),
            (CopyFormat::Csv, ',', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT WITH (FORMAT csv)"),
            (CopyFormat::Csv, ',', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT WITH (CSV, HEADER)"),
            (CopyFormat::Csv, ',', true)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT WITH (DELIMITER '|', FORMAT csv)"),
            (CopyFormat::Csv, '|', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '|')"),
            (CopyFormat::Csv, '|', false)
        );
        assert_eq!(
            copy_opts("COPY t FROM STDIN WITH (DELIMITER '§', FORMAT csv)"),
            (CopyFormat::Csv, '§', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT WITH (DELIMITER ',', FORMAT text)"),
            (CopyFormat::Text, ',', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT WITH (FORMAT text, DELIMITER ',')"),
            (CopyFormat::Text, ',', false)
        );
        assert_eq!(
            copy_opts("COPY t FROM STDIN WITH (FORMAT text, DELIMITER '§')"),
            (CopyFormat::Text, '§', false)
        );
        assert_eq!(
            copy_opts("COPY t FROM STDIN WITH (FORMAT text, DELIMITER '|')"),
            (CopyFormat::Text, '|', false)
        );
        for (delim_lit, expected) in [
            (r"'\'", '\\'),
            ("E'\\\\'", '\\'),
            ("'t'", 't'),
            ("'n'", 'n'),
            ("'r'", 'r'),
            ("'N'", 'N'),
            ("'.'", '.'),
        ] {
            for opts in [
                format!("WITH (FORMAT csv, DELIMITER {delim_lit})"),
                format!("WITH (DELIMITER {delim_lit}, FORMAT csv)"),
            ] {
                let sql = format!("COPY t FROM STDIN {opts}");
                assert_eq!(copy_opts(&sql), (CopyFormat::Csv, expected, false), "{sql}");
            }
        }
        assert_eq!(
            copy_opts("COPY t FROM STDIN WITH (DELIMITER '\"', FORMAT text)"),
            (CopyFormat::Text, '"', false)
        );
        assert_eq!(
            copy_opts("COPY t FROM STDIN DELIMITER ';'"),
            (CopyFormat::Text, ';', false)
        );
        assert_eq!(
            copy_opts("COPY t TO STDOUT DELIMITER ';'"),
            (CopyFormat::Text, ';', false)
        );
        assert_eq!(
            parse_sql("COPY t TO STDOUT WITH (FORMAT binary)")
                .unwrap_err()
                .code,
            RdbErrorCode::FeatureNotSupported
        );
        for sql in [
            "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '\"')",
            "COPY t FROM STDIN WITH (DELIMITER '\"', FORMAT csv)",
            "COPY t FROM STDIN WITH (FORMAT csv, DELIMITER E'\\n')",
            "COPY t TO STDOUT WITH (DELIMITER E'\\r', FORMAT csv)",
        ] {
            assert_eq!(
                parse_sql(sql).unwrap_err().code,
                RdbErrorCode::SyntaxError,
                "input: {sql}"
            );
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
            ] {
                let sql = format!("COPY t {dir} {opts}");
                assert_eq!(
                    parse_sql(&sql).expect_err(&sql).code,
                    RdbErrorCode::SyntaxError,
                    "input: {sql}"
                );
            }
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

    async fn open_test_engine() -> (tempfile::TempDir, std::sync::Arc<RdbEngine>) {
        use std::sync::Arc;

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
        (dir, engine)
    }

    #[tokio::test]
    async fn copy_rejects_malformed_delimiter_without_writing_or_emitting() {
        use contracts::rdb::{RdbPort, RdbSessionContext};

        let (_dir, engine) = open_test_engine().await;
        let s = RdbSessionContext::default();

        engine
            .execute_statement_capped(
                &s,
                "CREATE TABLE t (id INT4 PRIMARY KEY, name TEXT)",
                &[],
                None,
            )
            .await
            .unwrap();

        for (sql, payload) in [
            (
                "COPY t FROM STDIN WITH (FORMAT csv, DELIMITER '')",
                b"1,a\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT csv, DELIMITER 7)",
                b"2,b\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT csv, DELIMITER '||')",
                b"3|c\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (DELIMITER '', FORMAT text)",
                b"4\td\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (DELIMITER 'n', FORMAT text)",
                b"5na\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '\\')",
                b"6\\a\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '.')",
                b"7.a\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 'N')",
                b"8Na\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 't')",
                b"9ta\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 'r')",
                b"10ra\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER E'\\n')",
                b"11\na\n".as_slice(),
            ),
            (
                "COPY t FROM STDIN WITH (FORMAT text, DELIMITER E'\\r')",
                b"12\ra\n".as_slice(),
            ),
        ] {
            assert_eq!(
                engine.copy_in(&s, sql, payload).await.unwrap_err().code,
                RdbErrorCode::SyntaxError,
                "input: {sql}"
            );
        }
        let count = engine
            .execute_statement_capped(&s, "SELECT COUNT(*) FROM t", &[], None)
            .await
            .unwrap();
        assert_eq!(count.rows[0].values[0], RdbValue::Int8(0));

        assert_eq!(
            engine
                .copy_in(&s, "COPY t FROM STDIN WITH (FORMAT csv)", b"1,a\n")
                .await
                .unwrap()
                .rows_affected,
            1
        );
        for sql in [
            "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '')",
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
        ] {
            assert_eq!(
                engine.copy_out(&s, sql).await.unwrap_err().code,
                RdbErrorCode::SyntaxError,
                "input: {sql}"
            );
        }
        let ok = engine
            .copy_out(&s, "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '|')")
            .await
            .unwrap();
        assert_eq!(
            (ok.rows_exported, ok.payload.as_slice()),
            (1, b"1|a\n".as_slice())
        );
    }

    #[test]
    fn csv_codec_round_trips_special_markers_and_rejects_malformed() {
        let mut out = Vec::new();
        encode_copy_record(
            CopyFormat::Csv,
            &mut out,
            [None, Some("\\N"), Some("\\."), Some("")],
            ',',
            1024,
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "\\N,\"\\N\",\"\\.\",\"\"\n"
        );

        let mut rows = Vec::new();
        decode_csv_records(std::str::from_utf8(&out).unwrap(), ',', |r| {
            rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            rows,
            vec![vec![
                None,
                Some("\\N".into()),
                Some("\\.".into()),
                Some(String::new())
            ]]
        );

        let mut single_empty = Vec::new();
        encode_copy_record(CopyFormat::Csv, &mut single_empty, [Some("")], ',', 1024).unwrap();
        let mut empty_rows = Vec::new();
        decode_csv_records(std::str::from_utf8(&single_empty).unwrap(), ',', |r| {
            empty_rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(empty_rows, vec![vec![Some(String::new())]]);

        for bad in ["\"unterminated", "a\"b,c\n", "\"a\"x,c\n"] {
            let err = decode_csv_records(bad, ',', |_| Ok(())).unwrap_err();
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
        let mut out = Vec::new();
        let err =
            encode_copy_record(CopyFormat::Csv, &mut out, [Some("a\"b")], ',', 6).unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);

        let mut fits = Vec::new();
        encode_copy_record(CopyFormat::Csv, &mut fits, [Some("a\"b")], ',', 7).unwrap();
        assert_eq!(fits, b"\"a\"\"b\"\n");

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
        let mut text_out = Vec::new();
        let err = encode_copy_record(
            CopyFormat::Text,
            &mut text_out,
            vals.iter().map(RdbValue::to_pg_text_cow),
            '\t',
            expected.len() - 1,
        )
        .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);
        text_out.clear();
        encode_copy_record(
            CopyFormat::Text,
            &mut text_out,
            vals.iter().map(RdbValue::to_pg_text_cow),
            '\t',
            expected.len(),
        )
        .unwrap();
        assert_eq!(text_out, expected);
    }

    #[test]
    fn text_codec_round_trips_markers_escapes_and_byte_cap() {
        let row = [
            None,
            Some("\\N"),
            Some("\\."),
            Some(""),
            Some("a\tb\nc\rd\\e"),
        ];
        let mut out = Vec::new();
        encode_copy_record(CopyFormat::Text, &mut out, row, '\t', 1024).unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "\\N\t\\\\N\t\\\\.\t\ta\\tb\\nc\\rd\\\\e\n"
        );
        let mut decoded = Vec::new();
        decode_text_records(std::str::from_utf8(&out).unwrap(), '\t', |r| {
            decoded.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            decoded,
            vec![vec![
                None,
                Some("\\N".into()),
                Some("\\.".into()),
                Some(String::new()),
                Some("a\tb\nc\rd\\e".into()),
            ]]
        );

        let mut single_empty = Vec::new();
        encode_copy_record(CopyFormat::Text, &mut single_empty, [Some("")], '\t', 1024).unwrap();
        assert_eq!(single_empty, b"\n");
        let mut empty_rows = Vec::new();
        decode_text_records("\n\n", '\t', |r| {
            empty_rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            empty_rows,
            vec![vec![Some(String::new())], vec![Some(String::new())]]
        );

        let mut boundary_rows = Vec::new();
        decode_text_records("a\tb\n\\.\nc\td\n", '\t', |r| {
            boundary_rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            boundary_rows,
            vec![vec![Some("a".into()), Some("b".into())]]
        );

        let mut crlf_rows = Vec::new();
        decode_text_records("\\N\r\n\\\\N\r\n\\.\r\nignored\r\n", '\t', |r| {
            crlf_rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(crlf_rows, vec![vec![None], vec![Some("\\N".into())]]);

        let custom = [
            Some("a§b"),
            Some("\\§"),
            Some("x\ty\nz\rw"),
            None,
            Some("\\N"),
            Some("\\."),
            Some(""),
        ];
        let mut custom_out = Vec::new();
        encode_copy_record(CopyFormat::Text, &mut custom_out, custom, '§', 1024).unwrap();
        assert_eq!(
            std::str::from_utf8(&custom_out).unwrap(),
            "a\\§b§\\\\\\§§x\\ty\\nz\\rw§\\N§\\\\N§\\\\.§\n"
        );
        let mut custom_rows = Vec::new();
        decode_text_records(std::str::from_utf8(&custom_out).unwrap(), '§', |r| {
            custom_rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            custom_rows,
            vec![vec![
                Some("a§b".into()),
                Some("\\§".into()),
                Some("x\ty\nz\rw".into()),
                None,
                Some("\\N".into()),
                Some("\\.".into()),
                Some(String::new()),
            ]]
        );

        // Escaped text output enforces exact byte ceiling.
        for (value, delim, expected) in [("a\nb", '\t', "a\\nb\n"), ("a§b", '§', "a\\§b\n")] {
            let mut capped = Vec::new();
            let err = encode_copy_record(
                CopyFormat::Text,
                &mut capped,
                [Some(value)],
                delim,
                expected.len() - 1,
            )
            .unwrap_err();
            assert_eq!(err.code, RdbErrorCode::OutOfMemory);
            capped.clear();
            encode_copy_record(
                CopyFormat::Text,
                &mut capped,
                [Some(value)],
                delim,
                expected.len(),
            )
            .unwrap();
            assert_eq!(capped, expected.as_bytes());
        }

        for bad in ["a\\", "a\\Nb\n", "a\\x\n", "a\\\n", "\\.\tx\n"] {
            let err = decode_text_records(bad, '\t', |_| Ok(())).unwrap_err();
            assert_eq!(
                err.code,
                RdbErrorCode::InvalidTextRepresentation,
                "input: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn copy_text_round_trips_end_to_end() {
        use contracts::rdb::{RdbPort, RdbSessionContext};

        let (_dir, engine) = open_test_engine().await;
        let s = RdbSessionContext::default();
        for ddl in [
            "CREATE TABLE src (id INT4 PRIMARY KEY, val TEXT)",
            "CREATE TABLE dst (id INT4 PRIMARY KEY, val TEXT)",
            "CREATE TABLE single_src (val TEXT)",
            "CREATE TABLE single_dst (val TEXT)",
        ] {
            engine
                .execute_statement_capped(&s, ddl, &[], None)
                .await
                .unwrap();
        }
        let samples = [
            RdbValue::Null,
            RdbValue::Text("\\N".into()),
            RdbValue::Text("\\.".into()),
            RdbValue::Text(String::new()),
            RdbValue::Text("a\tb\nc\rd\\e§f".into()),
        ];
        for (idx, val) in samples.iter().enumerate() {
            engine
                .execute_statement_capped(
                    &s,
                    "INSERT INTO src (id, val) VALUES ($1, $2)",
                    &[RdbValue::Int4(idx as i32), val.clone()],
                    None,
                )
                .await
                .unwrap();
        }
        for copy_opts in ["", " WITH (HEADER, DELIMITER '§')"] {
            let exported = engine
                .copy_out(&s, &format!("COPY src TO STDOUT{copy_opts}"))
                .await
                .unwrap();
            assert_eq!(exported.rows_exported, samples.len() as u64);
            let imported = engine
                .copy_in(
                    &s,
                    &format!("COPY dst FROM STDIN{copy_opts}"),
                    &exported.payload,
                )
                .await
                .unwrap();
            assert_eq!(imported.rows_affected, samples.len() as u64);
            let got = engine
                .execute_statement_capped(&s, "SELECT id, val FROM dst ORDER BY id", &[], None)
                .await
                .unwrap();
            let got_vals: Vec<&RdbValue> = got.rows.iter().map(|r| &r.values[1]).collect();
            assert_eq!(got_vals, samples.iter().collect::<Vec<_>>());
            engine
                .execute_statement_capped(&s, "DELETE FROM dst", &[], None)
                .await
                .unwrap();
        }

        for val in [RdbValue::Text(String::new()), RdbValue::Null] {
            engine
                .execute_statement_capped(
                    &s,
                    "INSERT INTO single_src (val) VALUES ($1)",
                    &[val],
                    None,
                )
                .await
                .unwrap();
        }
        let exported = engine
            .copy_out(&s, "COPY single_src (val) TO STDOUT")
            .await
            .unwrap();
        assert_eq!(exported.payload, b"\n\\N\n");
        let imported = engine
            .copy_in(&s, "COPY single_dst (val) FROM STDIN", &exported.payload)
            .await
            .unwrap();
        assert_eq!(imported.rows_affected, 2);
        let got = engine
            .execute_statement_capped(&s, "SELECT val FROM single_dst", &[], None)
            .await
            .unwrap();
        let got_vals: Vec<RdbValue> = got.rows.into_iter().map(|r| r.values[0].clone()).collect();
        assert_eq!(got_vals.len(), 2);
        assert!(got_vals.contains(&RdbValue::Text(String::new())));
        assert!(got_vals.contains(&RdbValue::Null));
    }
}
