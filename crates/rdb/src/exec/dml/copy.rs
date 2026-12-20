//! `COPY ... FROM STDIN` and bounded streaming `COPY ... TO STDOUT` execution.

use crate::{
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::{CopyFormat, Expr, InsertStmt},
};
use contracts::rdb::{
    RdbCommandTag, RdbCopyOutResp, RdbError, RdbQueryResult, RdbResult, RdbValue,
};
use std::ops::ControlFlow;

mod wire {
    use contracts::rdb::{RdbError, RdbResult};

    pub(super) const NULL_MARKER: &str = "\\N";
    pub(super) const END_OF_COPY_MARKER: &str = "\\.";

    pub(super) type FieldDecoder =
        fn(&str, usize, char, &[u8]) -> RdbResult<(Option<String>, usize, bool)>;

    fn line_end_len(bytes: &[u8]) -> Option<usize> {
        match bytes {
            [b'\n', ..] => Some(1),
            [b'\r', b'\n', ..] => Some(2),
            _ => None,
        }
    }

    pub(super) fn term_at(bytes: &[u8], pos: usize, delim: &[u8]) -> Option<(usize, bool)> {
        let rest = &bytes[pos..];
        if rest.starts_with(delim) {
            Some((pos + delim.len(), true))
        } else {
            line_end_len(rest).map(|n| (pos + n, false))
        }
    }

    pub(super) fn decode_records(
        text: &str,
        delimiter: char,
        skip_blank_lines: bool,
        decode_field: FieldDecoder,
        mut on_record: impl FnMut(Vec<Option<String>>) -> RdbResult<()>,
    ) -> RdbResult<()> {
        let bytes = text.as_bytes();
        let mut delim_buf = [0u8; 4];
        let delim = delimiter.encode_utf8(&mut delim_buf).as_bytes();
        let mut pos = 0;
        while pos < bytes.len() {
            if skip_blank_lines && let Some(n) = line_end_len(&bytes[pos..]) {
                pos += n;
                continue;
            }
            if bytes[pos..]
                .strip_prefix(END_OF_COPY_MARKER.as_bytes())
                .is_some_and(|r| r.is_empty() || line_end_len(r).is_some())
            {
                break;
            }
            let mut fields = Vec::new();
            loop {
                if pos == bytes.len() {
                    fields.push(Some(String::new()));
                    break;
                }
                let (field, next_pos, more) = decode_field(text, pos, delimiter, delim)?;
                fields.push(field);
                pos = next_pos;
                if !more {
                    break;
                }
            }
            on_record(fields)?;
        }
        Ok(())
    }

    pub(super) struct BoundedWriter<'a> {
        out: &'a mut Vec<u8>,
        max_bytes: usize,
        pub(super) delimiter: char,
        delim_buf: [u8; 4],
        delim_len: u8,
    }

    impl<'a> BoundedWriter<'a> {
        pub(super) fn new(out: &'a mut Vec<u8>, delimiter: char, max_bytes: usize) -> Self {
            let mut delim_buf = [0u8; 4];
            let delim_len = delimiter.encode_utf8(&mut delim_buf).len() as u8;
            Self {
                out,
                max_bytes,
                delimiter,
                delim_buf,
                delim_len,
            }
        }

        pub(super) fn push(&mut self, bytes: &[u8]) -> RdbResult<()> {
            if self.out.len().saturating_add(bytes.len()) > self.max_bytes {
                return Err(RdbError::out_of_memory(format!(
                    "COPY TO STDOUT export buffer exceeded {} byte ceiling",
                    self.max_bytes
                )));
            }
            self.out.extend_from_slice(bytes);
            Ok(())
        }

        pub(super) fn push_delim(&mut self) -> RdbResult<()> {
            let buf = self.delim_buf;
            self.push(&buf[..self.delim_len as usize])
        }

        pub(super) fn write_record<S: AsRef<str>>(
            &mut self,
            fields: impl IntoIterator<Item = Option<S>>,
            encode_field: fn(&mut Self, &str) -> RdbResult<()>,
        ) -> RdbResult<()> {
            for (idx, field) in fields.into_iter().enumerate() {
                if idx > 0 {
                    self.push_delim()?;
                }
                match field.as_ref().map(AsRef::as_ref) {
                    None => self.push(NULL_MARKER.as_bytes())?,
                    Some(value) => encode_field(self, value)?,
                }
            }
            self.push(b"\n")
        }
    }
}

mod csv {
    use super::wire::{self, BoundedWriter, END_OF_COPY_MARKER, NULL_MARKER};
    use contracts::rdb::{RdbError, RdbResult};

    pub(super) fn encode_field(out: &mut BoundedWriter<'_>, value: &str) -> RdbResult<()> {
        let quote = value.is_empty()
            || value == NULL_MARKER
            || value == END_OF_COPY_MARKER
            || value.contains([out.delimiter, '"', '\n', '\r']);
        if !quote {
            return out.push(value.as_bytes());
        }
        out.push(b"\"")?;
        for (i, part) in value.split('"').enumerate() {
            if i > 0 {
                out.push(b"\"\"")?;
            }
            out.push(part.as_bytes())?;
        }
        out.push(b"\"")
    }

    pub(super) fn decode_field(
        text: &str,
        mut pos: usize,
        _delimiter: char,
        delim: &[u8],
    ) -> RdbResult<(Option<String>, usize, bool)> {
        let bytes = text.as_bytes();
        if bytes[pos] == b'"' {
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
            if pos == bytes.len() {
                return Ok((Some(value), pos, false));
            }
            let (next_pos, more) = wire::term_at(bytes, pos, delim).ok_or_else(|| {
                RdbError::invalid_text_rep("unexpected character after closing quote in CSV field")
            })?;
            return Ok((Some(value), next_pos, more));
        }
        let start = pos;
        let (end, next_pos, more) = loop {
            let Some(ch) = text[pos..].chars().next() else {
                break (pos, pos, false);
            };
            if ch == '"' {
                return Err(RdbError::invalid_text_rep(
                    "unexpected quote in unquoted CSV field",
                ));
            }
            if let Some((next_pos, more)) = wire::term_at(bytes, pos, delim) {
                break (pos, next_pos, more);
            }
            pos += ch.len_utf8();
        };
        let raw = &text[start..end];
        Ok(((raw != NULL_MARKER).then(|| raw.to_owned()), next_pos, more))
    }
}

mod text {
    use super::wire::{self, BoundedWriter, NULL_MARKER};
    use contracts::rdb::{RdbError, RdbResult};

    pub(super) fn encode_field(out: &mut BoundedWriter<'_>, value: &str) -> RdbResult<()> {
        let mut start = 0;
        for (idx, ch) in value.char_indices() {
            let escaped: Option<&[u8]> = match ch {
                '\\' => Some(b"\\\\"),
                '\t' => Some(b"\\t"),
                '\n' => Some(b"\\n"),
                '\r' => Some(b"\\r"),
                c if c == out.delimiter => None,
                _ => continue,
            };
            if idx > start {
                out.push(&value.as_bytes()[start..idx])?;
            }
            match escaped {
                Some(bytes) => out.push(bytes)?,
                None => {
                    out.push(b"\\")?;
                    out.push_delim()?;
                }
            }
            start = idx + ch.len_utf8();
        }
        if start < value.len() {
            out.push(&value.as_bytes()[start..])?;
        }
        Ok(())
    }

    pub(super) fn decode_field(
        text: &str,
        mut pos: usize,
        delimiter: char,
        delim: &[u8],
    ) -> RdbResult<(Option<String>, usize, bool)> {
        let bytes = text.as_bytes();
        if bytes[pos..].starts_with(NULL_MARKER.as_bytes()) {
            let after = pos + NULL_MARKER.len();
            let term = if after == bytes.len() {
                Some((after, false))
            } else {
                wire::term_at(bytes, after, delim)
            };
            if let Some((next_pos, more)) = term {
                return Ok((None, next_pos, more));
            }
        }
        let mut span_start = pos;
        let mut value: Option<String> = None;
        let (end, next_pos, more) = loop {
            let Some(ch) = text[pos..].chars().next() else {
                break (pos, pos, false);
            };
            if let Some((next_pos, more)) = wire::term_at(bytes, pos, delim) {
                break (pos, next_pos, more);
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
        Ok((Some(field), next_pos, more))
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
        let (skip_blank, decode_field): (bool, wire::FieldDecoder) = match format {
            CopyFormat::Csv => (true, csv::decode_field),
            CopyFormat::Text => (false, text::decode_field),
        };
        let mut rows = Vec::new();
        let mut skip_header = header;
        wire::decode_records(text, delimiter, skip_blank, decode_field, |fields| {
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
        let encode_field = match format {
            CopyFormat::Csv => csv::encode_field,
            CopyFormat::Text => text::encode_field,
        };
        let mut out = Vec::new();
        let mut writer =
            wire::BoundedWriter::new(&mut out, delimiter, self.config.max_copy_out_bytes);
        let mut rows_exported = 0u64;
        if header {
            writer.write_record(
                col_indices.iter().map(|&i| Some(&tbl.columns[i].name)),
                encode_field,
            )?;
        }
        self.visit_table_rows_stream(
            session,
            session.tx_id,
            &db,
            &tbl,
            session.as_of,
            |_, vals| {
                writer.write_record(
                    col_indices.iter().map(|&i| vals[i].to_pg_text_cow()),
                    encode_field,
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
            encode_field: fn(&mut wire::BoundedWriter<'_>, &str) -> RdbResult<()>,
            delimiter: char,
            fields: impl IntoIterator<Item = Option<S>>,
            max_bytes: usize,
        ) -> RdbResult<Vec<u8>> {
            let mut out = Vec::new();
            wire::BoundedWriter::new(&mut out, delimiter, max_bytes)
                .write_record(fields, encode_field)?;
            Ok(out)
        }

        fn decode(
            skip_blank: bool,
            decode_field: wire::FieldDecoder,
            input: &str,
            delimiter: char,
        ) -> RdbResult<Vec<Vec<Option<String>>>> {
            let mut rows = Vec::new();
            wire::decode_records(input, delimiter, skip_blank, decode_field, |r| {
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
            let out = encode(csv::encode_field, ',', row, 1024).unwrap();
            assert_eq!(out, b"\\N,\"\\N\",\"\\.\",\"\"\n");
            let wire = std::str::from_utf8(&out).unwrap();
            assert_eq!(
                decode(true, csv::decode_field, wire, ',').unwrap(),
                [own(&row)]
            );

            let empty = encode(csv::encode_field, ',', [Some("")], 1024).unwrap();
            assert_eq!(
                decode(
                    true,
                    csv::decode_field,
                    std::str::from_utf8(&empty).unwrap(),
                    ','
                )
                .unwrap(),
                vec![vec![Some(String::new())]]
            );

            for (input, exp) in [
                ("1\n\\.\n2\n", &[&[Some("1")][..]][..]),
                ("1\r\n\\.\r\n2\r\n", &[&[Some("1")]]),
                ("1\n\\.\n\"unterminated", &[&[Some("1")]]),
                ("1\r\n\\.\r\n\"unterminated", &[&[Some("1")]]),
                ("1\n\\.", &[&[Some("1")]]),
                ("\"\\.\"\n1\n", &[&[Some("\\.")], &[Some("1")]]),
                ("\"a\n\\.\nb\"\n\\.\n2\n", &[&[Some("a\n\\.\nb")]]),
                ("\\.,a\n\\.\n2\n", &[&[Some("\\."), Some("a")]]),
            ] {
                let got = decode(true, csv::decode_field, input, ',').unwrap();
                let exp: Vec<_> = exp.iter().map(|r| own(r)).collect();
                assert_eq!(got, exp, "input: {input:?}");
            }

            for bad in ["\"unterminated", "a\"b,c\n", "\"a\"x,c\n"] {
                let err = decode(true, csv::decode_field, bad, ',').unwrap_err();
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
                encode(csv::encode_field, ',', [Some("a\"b")], 6)
                    .unwrap_err()
                    .code,
                RdbErrorCode::OutOfMemory
            );
            assert_eq!(
                encode(csv::encode_field, ',', [Some("a\"b")], 7).unwrap(),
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
                encode(text::encode_field, '\t', fields(), expected.len() - 1)
                    .unwrap_err()
                    .code,
                RdbErrorCode::OutOfMemory
            );
            assert_eq!(
                encode(text::encode_field, '\t', fields(), expected.len()).unwrap(),
                expected
            );
        }

        #[test]
        fn text_codec_round_trips_markers_escapes_and_byte_cap() {
            let dec = |s: &str, d| decode(false, text::decode_field, s, d);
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
                    encode(text::encode_field, d, r.iter().copied(), 1024).unwrap(),
                    wire.as_bytes()
                );
                assert_eq!(dec(wire, d).unwrap(), [own(r)]);
            }
            assert_eq!(
                encode(text::encode_field, '\t', [Some("")], 1024).unwrap(),
                b"\n"
            );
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
                    encode(text::encode_field, d, [Some(v)], exp.len() - 1)
                        .unwrap_err()
                        .code,
                    RdbErrorCode::OutOfMemory
                );
                assert_eq!(
                    encode(text::encode_field, d, [Some(v)], exp.len()).unwrap(),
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
