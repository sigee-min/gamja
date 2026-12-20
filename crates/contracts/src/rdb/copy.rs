//! Canonical PostgreSQL `COPY` grammar shared by gateway preflight and `crates/rdb`.

use super::{
    RdbError, RdbResult,
    sql_token::{SqlCursor, SqlToken, decode_quoted_ident, decode_string_lit},
};

/// Direction of a PostgreSQL `COPY` statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyDirection {
    FromStdin,
    ToStdout,
}

/// Wire format of a PostgreSQL `COPY` statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFormat {
    Text,
    Csv,
}

/// Parsed and validated `COPY <table> [(<cols>)] FROM STDIN | TO STDOUT [options]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopySpec {
    pub schema: Option<String>,
    pub table: String,
    pub columns: Option<Vec<String>>,
    pub direction: CopyDirection,
    pub format: CopyFormat,
    pub delimiter: char,
    pub header: bool,
}

/// Parse `sql` when its first token is `COPY`; return `Ok(None)` without allocating otherwise.
pub fn parse_copy(sql: &str) -> RdbResult<Option<CopySpec>> {
    let mut cursor = SqlCursor::new(sql);
    match cursor.next_token()? {
        Some(t) if t.is_kw("COPY") => parse_copy_after_keyword(&mut cursor).map(Some),
        _ => Ok(None),
    }
}

/// Parse a `COPY` statement after its leading `COPY` keyword has been consumed.
pub fn parse_copy_after_keyword(cursor: &mut SqlCursor<'_>) -> RdbResult<CopySpec> {
    let first = next_ident(cursor)?;
    let mut tok = cursor.next_token()?;
    let (schema, table) = if tok == Some(SqlToken::Dot) {
        let second = next_ident(cursor)?;
        tok = cursor.next_token()?;
        (Some(first), second)
    } else {
        (None, first)
    };
    let columns = if tok == Some(SqlToken::LParen) {
        let mut cols = Vec::new();
        loop {
            let col = match cursor.next_token()? {
                Some(SqlToken::Word(w)) => w.to_ascii_lowercase(),
                Some(SqlToken::QuotedIdent(raw)) => decode_quoted_ident(raw),
                Some(SqlToken::RParen) if cols.is_empty() => {
                    return Err(RdbError::syntax("COPY column list cannot be empty"));
                }
                other => {
                    return Err(RdbError::syntax(format!(
                        "expected COPY column name, found {other:?}"
                    )));
                }
            };
            cols.push(col);
            match cursor.next_token()? {
                Some(SqlToken::Comma) => {}
                Some(SqlToken::RParen) => break,
                other => {
                    return Err(RdbError::syntax(format!(
                        "expected ',' or ')' in COPY column list, found {other:?}"
                    )));
                }
            }
        }
        tok = cursor.next_token()?;
        Some(cols)
    } else {
        None
    };
    let direction = match tok {
        Some(t) if t.is_kw("FROM") => match cursor.next_token()? {
            Some(d) if d.is_kw("STDIN") => CopyDirection::FromStdin,
            other => return Err(RdbError::syntax(format!("expected STDIN, found {other:?}"))),
        },
        Some(t) if t.is_kw("TO") => match cursor.next_token()? {
            Some(d) if d.is_kw("STDOUT") => CopyDirection::ToStdout,
            other => {
                return Err(RdbError::syntax(format!(
                    "expected STDOUT, found {other:?}"
                )));
            }
        },
        _ => return Err(RdbError::syntax("COPY requires FROM STDIN or TO STDOUT")),
    };
    let (mut format, mut explicit_delimiter, mut header) = (None, None, None);
    let mut tok = cursor.next_token()?;
    let has_with = tok.is_some_and(|t| t.is_kw("WITH"));
    if has_with {
        tok = cursor.next_token()?;
    }
    if has_with || tok == Some(SqlToken::LParen) || tok.is_some_and(|t| t.is_kw("DELIMITER")) {
        let in_parens = tok == Some(SqlToken::LParen);
        if in_parens {
            tok = cursor.next_token()?;
        }
        let mut parsed_any = false;
        loop {
            let Some(cur) = tok else {
                if in_parens || !parsed_any {
                    return Err(RdbError::syntax("incomplete COPY options"));
                }
                break;
            };
            let mut is_header = false;
            if cur.is_kw("FORMAT") {
                if format.is_some() {
                    return Err(RdbError::syntax(
                        "conflicting or redundant COPY FORMAT option",
                    ));
                }
                let fmt = next_ident(cursor)?;
                format = Some(match fmt.as_str() {
                    "csv" => CopyFormat::Csv,
                    "text" => CopyFormat::Text,
                    other => {
                        return Err(RdbError::feature_not_supported(format!(
                            "unsupported COPY format '{other}'"
                        )));
                    }
                });
            } else if cur.is_kw("CSV") {
                if format.is_some() {
                    return Err(RdbError::syntax(
                        "conflicting or redundant COPY FORMAT option",
                    ));
                }
                format = Some(CopyFormat::Csv);
            } else if cur.is_kw("DELIMITER") {
                if explicit_delimiter.is_some() {
                    return Err(RdbError::syntax(
                        "conflicting or redundant COPY DELIMITER option",
                    ));
                }
                explicit_delimiter = Some(parse_copy_delimiter(cursor)?);
            } else if cur.is_kw("HEADER") {
                if header.is_some() {
                    return Err(RdbError::syntax(
                        "conflicting or redundant COPY HEADER option",
                    ));
                }
                is_header = true;
            } else if in_parens || !parsed_any {
                return Err(RdbError::syntax(format!(
                    "expected COPY option, found {cur:?}"
                )));
            } else {
                tok = Some(cur);
                break;
            }
            parsed_any = true;
            tok = cursor.next_token()?;
            if is_header {
                header = if tok.is_some_and(|t| t.is_kw("TRUE")) {
                    tok = cursor.next_token()?;
                    Some(true)
                } else if tok.is_some_and(|t| t.is_kw("FALSE")) {
                    tok = cursor.next_token()?;
                    Some(false)
                } else {
                    Some(true)
                };
            }
            if in_parens {
                match tok {
                    Some(SqlToken::Comma) => tok = cursor.next_token()?,
                    Some(SqlToken::RParen) => {
                        tok = cursor.next_token()?;
                        break;
                    }
                    other => {
                        return Err(RdbError::syntax(format!(
                            "expected ',' or ')' in COPY options, found {other:?}"
                        )));
                    }
                }
            }
        }
    }
    while tok == Some(SqlToken::Semicolon) {
        tok = cursor.next_token()?;
    }
    if let Some(extra) = tok {
        return Err(RdbError::syntax(format!(
            "unexpected trailing token {extra:?} in COPY statement"
        )));
    }
    let format = format.unwrap_or(CopyFormat::Text);
    let header = header.unwrap_or(false);
    let delimiter = explicit_delimiter.unwrap_or(match format {
        CopyFormat::Csv => ',',
        CopyFormat::Text => '\t',
    });
    let invalid_label = match (format, delimiter) {
        (CopyFormat::Csv, '"' | '\n' | '\r' | '\\' | 'N') => Some("CSV"),
        (CopyFormat::Text, '\\' | '\n' | '\r' | 't' | 'n' | 'r' | 'N' | '.') => Some("text"),
        _ => None,
    };
    if let Some(label) = invalid_label {
        return Err(RdbError::syntax(format!(
            "invalid {label} COPY delimiter {delimiter:?}"
        )));
    }
    Ok(CopySpec {
        schema,
        table,
        columns,
        direction,
        format,
        delimiter,
        header,
    })
}

fn next_ident(cursor: &mut SqlCursor<'_>) -> RdbResult<String> {
    match cursor.next_token()? {
        Some(SqlToken::Word(w)) => Ok(w.to_ascii_lowercase()),
        Some(SqlToken::QuotedIdent(raw)) => Ok(decode_quoted_ident(raw)),
        other => Err(RdbError::syntax(format!(
            "expected identifier, found {other:?}"
        ))),
    }
}

fn parse_copy_delimiter(cursor: &mut SqlCursor<'_>) -> RdbResult<char> {
    let raw_str = match cursor.next_token()? {
        Some(SqlToken::StringLit { raw, escaped }) => decode_string_lit(raw, escaped),
        Some(SqlToken::DollarString { tag: "$$", body }) => body.to_owned(),
        other => {
            return Err(RdbError::syntax(format!(
                "COPY delimiter must be a single-character string literal, found {other:?}"
            )));
        }
    };
    let mut chars = raw_str.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) => Ok(ch),
        _ => Err(RdbError::syntax(format!(
            "COPY delimiter must be a single character, got {raw_str:?}"
        ))),
    }
}
