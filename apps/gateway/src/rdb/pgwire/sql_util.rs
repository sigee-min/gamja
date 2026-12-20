//! Lexer-safe SQL statement splitting, COPY direction detection, and session option helpers.

use crate::rdb::sql_scan::{Marker, markers};
use contracts::{
    branch::AsOfPoint,
    rdb::{RdbError, RdbResult, RdbSessionContext},
};
use std::collections::BTreeMap;

/// Direction of a PostgreSQL `COPY` statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyDirection {
    FromStdin,
    ToStdout,
}

/// Split semicolon-separated SQL statements while respecting single/double quotes,
/// `E'...'` backslash escapes, dollar-quoted strings (`$$...$$` / `$tag$...$tag$`),
/// `--` comments, and nested `/* ... */` comments.
pub fn split_sql_statements(sql: &str) -> Vec<&str> {
    let mut lexer = CopyLexer::new(sql);
    let mut start = 0;
    let mut stmts = Vec::new();
    loop {
        match lexer.next_token() {
            Ok(Some(CopyToken::Semicolon)) => {
                let stmt = sql[start..lexer.pos - 1].trim();
                if !stmt.is_empty() {
                    stmts.push(stmt);
                }
                start = lexer.pos;
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(()) => {
                let stmt = sql[start..].trim();
                if !stmt.is_empty() {
                    stmts.push(stmt);
                }
                break;
            }
        }
    }
    stmts
}

/// Maximum positional `$N` placeholder ordinal allowed by the PostgreSQL wire protocol (`i16::MAX`).
pub const MAX_POSITIONAL_PARAMS: usize = i16::MAX as usize;

/// Count and validate the highest `$N` positional parameter placeholder referenced in `sql`.
///
/// Fails closed if any `$N` placeholder is `$0`, overflows `usize`, or exceeds
/// [`MAX_POSITIONAL_PARAMS`], preventing attacker-controlled ordinals such as `$999999999`
/// from triggering large allocations.
pub fn count_positional_params(sql: &str) -> contracts::rdb::RdbResult<usize> {
    let mut max_idx = 0;
    for (_, marker) in markers(sql) {
        if let Marker::Positional(raw) = marker {
            let n = raw.parse::<usize>().map_err(|_| {
                contracts::rdb::RdbError::syntax(format!(
                    "positional parameter ${raw} exceeds maximum allowed ordinal ({MAX_POSITIONAL_PARAMS})"
                ))
            })?;
            if n == 0 || n > MAX_POSITIONAL_PARAMS {
                return Err(contracts::rdb::RdbError::syntax(format!(
                    "positional parameter ${n} out of range (1..={MAX_POSITIONAL_PARAMS})"
                )));
            }
            max_idx = max_idx.max(n);
        }
    }
    Ok(max_idx)
}

/// Detect whether `sql` is a `COPY ... FROM STDIN` or `COPY ... TO STDOUT` command.
///
/// Tokenizes the supported statement shape while skipping SQL whitespace, `--` line
/// comments, and nested `/* ... */` block comments, ignoring direction text inside
/// quoted identifiers, string literals, and comments.
pub fn classify_copy(sql: &str) -> Option<CopyDirection> {
    let mut lexer = CopyLexer::new(sql);
    if !lexer.next_token().ok()??.is_kw("COPY") {
        return None;
    }
    if !lexer.next_token().ok()??.is_ident() {
        return None;
    }
    let mut tok = lexer.next_token().ok()??;
    if matches!(tok, CopyToken::Dot) {
        if !lexer.next_token().ok()??.is_ident() {
            return None;
        }
        tok = lexer.next_token().ok()??;
    }
    if matches!(tok, CopyToken::LParen) {
        loop {
            tok = lexer.next_token().ok()??;
            if !tok.is_ident() {
                return None;
            }
            match lexer.next_token().ok()?? {
                CopyToken::Comma => {}
                CopyToken::RParen => break,
                _ => return None,
            }
        }
        tok = lexer.next_token().ok()??;
    }
    let dir = if tok.is_kw("FROM") && lexer.next_token().ok()??.is_kw("STDIN") {
        CopyDirection::FromStdin
    } else if tok.is_kw("TO") && lexer.next_token().ok()??.is_kw("STDOUT") {
        CopyDirection::ToStdout
    } else {
        return None;
    };
    validate_copy_tail(&mut lexer).then_some(dir)
}

enum CopyToken<'a> {
    Word(&'a str),
    QuotedIdent(&'a str),
    StringLit(Option<char>),
    LParen,
    RParen,
    Comma,
    Dot,
    Semicolon,
    Other,
}

impl CopyToken<'_> {
    fn is_kw(&self, kw: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    fn is_ident(&self) -> bool {
        matches!(self, Self::Word(_) | Self::QuotedIdent(_))
    }
}

struct CopyLexer<'a> {
    sql: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CopyLexer<'a> {
    fn new(sql: &'a str) -> Self {
        Self {
            sql,
            bytes: sql.as_bytes(),
            pos: 0,
        }
    }

    fn skip_trivia(&mut self) -> Result<(), ()> {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'-' && self.bytes.get(self.pos + 1) == Some(&b'-') {
                self.pos += 2;
                while let Some(&c) = self.bytes.get(self.pos) {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'*') {
                self.pos += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    match &self.bytes[self.pos..] {
                        [b'/', b'*', ..] => {
                            depth += 1;
                            self.pos += 2;
                        }
                        [b'*', b'/', ..] => {
                            depth -= 1;
                            self.pos += 2;
                        }
                        [] => return Err(()),
                        _ => self.pos += 1,
                    }
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn scan_string_lit(&mut self, backslash_escape: bool) -> Result<Option<char>, ()> {
        self.pos += 1;
        let mut first = None;
        let mut count = 0usize;
        let mut push = |ch: char| {
            if count == 0 {
                first = Some(ch);
            }
            count += 1;
        };
        while let Some(&b) = self.bytes.get(self.pos) {
            if backslash_escape && b == b'\\' {
                self.pos += 1;
                let ch = self.sql[self.pos..].chars().next().ok_or(())?;
                self.pos += ch.len_utf8();
                match ch {
                    'n' => push('\n'),
                    'r' => push('\r'),
                    't' => push('\t'),
                    '\\' => push('\\'),
                    '\'' => push('\''),
                    other => {
                        push('\\');
                        push(other);
                    }
                }
                continue;
            }
            if b == b'\'' {
                if self.bytes.get(self.pos + 1) == Some(&b'\'') {
                    self.pos += 2;
                    push('\'');
                } else {
                    self.pos += 1;
                    return Ok((count == 1).then_some(first).flatten());
                }
            } else {
                let ch = self.sql[self.pos..].chars().next().ok_or(())?;
                self.pos += ch.len_utf8();
                push(ch);
            }
        }
        Err(())
    }

    fn scan_quoted_ident(&mut self) -> Result<&'a str, ()> {
        self.pos += 1;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                if self.bytes.get(self.pos + 1) == Some(&b'"') {
                    self.pos += 2;
                } else {
                    let ident = &self.sql[start..self.pos];
                    self.pos += 1;
                    return Ok(ident);
                }
            } else {
                let ch = self.sql[self.pos..].chars().next().ok_or(())?;
                self.pos += ch.len_utf8();
            }
        }
        Err(())
    }

    fn next_token(&mut self) -> Result<Option<CopyToken<'a>>, ()> {
        self.skip_trivia()?;
        let Some(&b) = self.bytes.get(self.pos) else {
            return Ok(None);
        };
        let escaped_str = matches!(b, b'E' | b'e') && self.bytes.get(self.pos + 1) == Some(&b'\'');
        if b == b'\'' || escaped_str {
            if escaped_str {
                self.pos += 1;
            }
            return Ok(Some(CopyToken::StringLit(
                self.scan_string_lit(escaped_str)?,
            )));
        }
        if b == b'"' {
            return Ok(Some(CopyToken::QuotedIdent(self.scan_quoted_ident()?)));
        }
        if b == b'$' {
            let start = self.pos;
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
                return Ok(Some(CopyToken::Other));
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                self.pos += 1;
            }
            if self.bytes.get(self.pos) == Some(&b'$') {
                let tag = &self.sql[start..=self.pos];
                let rest = &self.sql[self.pos + 1..];
                let rel = rest.find(tag).ok_or(())?;
                let content = &rest[..rel];
                self.pos += 1 + rel + tag.len();
                if tag == "$$" {
                    let mut chars = content.chars();
                    let single = match (chars.next(), chars.next()) {
                        (Some(ch), None) => Some(ch),
                        _ => None,
                    };
                    return Ok(Some(CopyToken::StringLit(single)));
                }
            }
            return Ok(Some(CopyToken::Other));
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = self.pos;
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
            {
                self.pos += 1;
            }
            return Ok(Some(CopyToken::Word(&self.sql[start..self.pos])));
        }
        let step = self.sql[self.pos..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        self.pos += step;
        let tok = match b {
            b'(' => CopyToken::LParen,
            b')' => CopyToken::RParen,
            b',' => CopyToken::Comma,
            b'.' => CopyToken::Dot,
            b';' => CopyToken::Semicolon,
            _ => CopyToken::Other,
        };
        Ok(Some(tok))
    }
}

fn valid_copy_delimiter(format: Option<bool>, delimiter: Option<char>) -> bool {
    let is_csv = format.unwrap_or(false);
    let delim = delimiter.unwrap_or(if is_csv { ',' } else { '\t' });
    if is_csv {
        !matches!(delim, '"' | '\n' | '\r' | '\\' | 'N')
    } else {
        !matches!(delim, '\\' | '\n' | '\r' | 't' | 'n' | 'r' | 'N' | '.')
    }
}

/// Mirror `crates/rdb/src/sql/parser/dml.rs:301-390` so invalid COPY options
/// fall through to the engine and surface its `42601`/`0A000` error before transfer.
fn validate_copy_tail(lexer: &mut CopyLexer<'_>) -> bool {
    let mut cur = match lexer.next_token() {
        Ok(None) => return true,
        Ok(Some(CopyToken::Semicolon)) => return trailing_semicolons_only(lexer),
        Ok(Some(tok)) => Some(tok),
        Err(()) => return false,
    };
    if cur.as_ref().is_some_and(|t| t.is_kw("WITH")) {
        cur = match lexer.next_token() {
            Ok(tok) => tok,
            Err(()) => return false,
        };
    } else if !cur
        .as_ref()
        .is_some_and(|t| matches!(t, CopyToken::LParen) || t.is_kw("DELIMITER"))
    {
        return false;
    }
    let in_parens = matches!(cur, Some(CopyToken::LParen));
    if in_parens {
        cur = match lexer.next_token() {
            Ok(tok) => tok,
            Err(()) => return false,
        };
    }
    let (mut format, mut delimiter, mut header) = (None, None, false);
    loop {
        let Some(tok) = cur else {
            return !in_parens && valid_copy_delimiter(format, delimiter);
        };
        let mut is_header = false;
        if tok.is_kw("FORMAT") {
            if format.is_some() {
                return false;
            }
            format = match lexer.next_token() {
                Ok(Some(CopyToken::Word(w))) if w.eq_ignore_ascii_case("csv") => Some(true),
                Ok(Some(CopyToken::Word(w))) if w.eq_ignore_ascii_case("text") => Some(false),
                Ok(Some(CopyToken::QuotedIdent("csv"))) => Some(true),
                Ok(Some(CopyToken::QuotedIdent("text"))) => Some(false),
                _ => return false,
            };
        } else if tok.is_kw("CSV") {
            if format.is_some() {
                return false;
            }
            format = Some(true);
        } else if tok.is_kw("DELIMITER") {
            if delimiter.is_some() {
                return false;
            }
            delimiter = match lexer.next_token() {
                Ok(Some(CopyToken::StringLit(Some(ch)))) => Some(ch),
                _ => return false,
            };
        } else if tok.is_kw("HEADER") {
            if header {
                return false;
            }
            header = true;
            is_header = true;
        } else if in_parens {
            return false;
        } else if matches!(tok, CopyToken::Semicolon) {
            break;
        } else {
            return false;
        }
        cur = match lexer.next_token() {
            Ok(tok) => tok,
            Err(()) => return false,
        };
        if is_header
            && cur
                .as_ref()
                .is_some_and(|t| t.is_kw("TRUE") || t.is_kw("FALSE"))
        {
            cur = match lexer.next_token() {
                Ok(tok) => tok,
                Err(()) => return false,
            };
        }
        if in_parens {
            match cur {
                Some(CopyToken::Comma) => {
                    cur = match lexer.next_token() {
                        Ok(tok) => tok,
                        Err(()) => return false,
                    };
                }
                Some(CopyToken::RParen) => break,
                _ => return false,
            }
        }
    }
    trailing_semicolons_only(lexer) && valid_copy_delimiter(format, delimiter)
}

fn trailing_semicolons_only(lexer: &mut CopyLexer<'_>) -> bool {
    while let Ok(tok_opt) = lexer.next_token() {
        match tok_opt {
            None => return true,
            Some(CopyToken::Semicolon) => {}
            Some(_) => return false,
        }
    }
    false
}

/// Return `true` when `sql` is a read-only statement that can safely be pre-executed on `Describe`.
pub fn is_describable_query(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    let first = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(first.as_str(), "SELECT" | "SHOW" | "EXPLAIN" | "VALUES")
}

/// Apply PostgreSQL startup parameters (including `database`, `user`, `application_name`,
/// `options` like `-c branch=pr_123 -c as_of=42 -c search_path=tenant,public`, or direct
/// `branch` / `as_of` / `search_path` params).
///
/// Moves the remaining parameter map directly into `session.params` when empty so no
/// overlapping `BTreeMap` allocation occurs during session conversion.
pub fn apply_startup_params(
    mut params: BTreeMap<String, String>,
    session: &mut RdbSessionContext,
) -> RdbResult<()> {
    if let Some(v) = params.remove("user")
        && !v.is_empty()
    {
        session.user = v;
    }
    if let Some(v) = params.remove("database")
        && !v.is_empty()
    {
        session.database = v;
    }
    if let Some(v) = params.remove("branch")
        && !v.is_empty()
    {
        session.branch = Some(v);
    }
    if let Some(v) = params.remove("as_of") {
        session.as_of = Some(parse_as_of_generation(&v)?);
    }
    if let Some(v) = params.remove("search_path") {
        apply_session_kv("search_path", &v, session)?;
    }
    if session.params.is_empty() {
        let options = params.remove("options");
        session.params = params;
        if let Some(v) = options {
            parse_pg_options_with_direct_precedence(&v, session)?;
        }
    } else {
        for (k, v) in params {
            if k == "options" {
                parse_pg_options(&v, session)?;
            } else {
                session.params.insert(k, v);
            }
        }
    }
    if session.database.is_empty() && !session.user.is_empty() {
        session.database = "postgres".to_owned();
    }
    Ok(())
}

fn next_option_token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        *rest = "";
        return None;
    }
    let mut quoted = false;
    let mut end = trimmed.len();
    let mut chars = trimmed.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if quoted {
            if ch == '"' {
                if chars.peek().is_some_and(|(_, next)| *next == '"') {
                    chars.next();
                } else {
                    quoted = false;
                }
            }
        } else if ch == '"' {
            quoted = true;
        } else if ch.is_whitespace() {
            end = idx;
            break;
        }
    }
    let tok = &trimmed[..end];
    *rest = &trimmed[end..];
    Some(tok)
}

fn iter_pg_options(mut options: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        while let Some(tok) = next_option_token(&mut options) {
            let kv = if let Some(rest) = tok.strip_prefix("-c") {
                if rest.is_empty() {
                    next_option_token(&mut options).unwrap_or("")
                } else {
                    rest
                }
            } else if let Some(rest) = tok.strip_prefix("--") {
                rest
            } else {
                continue;
            };
            if let Some(pair) = kv.split_once('=') {
                return Some(pair);
            }
        }
        None
    })
}

fn parse_pg_options(options: &str, session: &mut RdbSessionContext) -> RdbResult<()> {
    for (k, v) in iter_pg_options(options) {
        apply_session_kv(k, v, session)?;
    }
    Ok(())
}

/// Apply `options` onto a `session` whose `session.params` already holds the direct startup
/// parameters moved in-place. Preserves the sorted `BTreeMap` traversal precedence where direct
/// parameters lexicographically greater than `"options"` (e.g. `work_mem`, `statement_timeout`)
/// take precedence over `options`, while `options` overrides direct parameters less than or equal
/// to `"options"` (e.g. `application_name`, `branch`, `as_of`).
fn parse_pg_options_with_direct_precedence(
    options: &str,
    session: &mut RdbSessionContext,
) -> RdbResult<()> {
    let mut deferred_after_options: Vec<(String, &str)> = Vec::new();
    for (k, v) in iter_pg_options(options) {
        let lower = k.to_ascii_lowercase();
        if matches!(lower.as_str(), "search_path" | "branch" | "as_of")
            || lower.as_str() <= "options"
        {
            apply_session_kv(k, v, session)?;
        } else if !session.params.contains_key(&lower) {
            deferred_after_options.push((lower, v));
        }
    }
    for (k, v) in deferred_after_options {
        session.params.insert(k, v.to_owned());
    }
    Ok(())
}

/// Apply a parser-validated `SET` assignment to persistent session state.
/// `LOCAL` assignments never mutate connection state.
pub fn apply_parsed_set(
    name: &str,
    values: &[String],
    local: bool,
    session: &mut RdbSessionContext,
) {
    if local {
        return;
    }
    session.apply_set_assignment(name, values);
}

fn parse_as_of_generation(raw: &str) -> RdbResult<AsOfPoint> {
    raw.parse::<u64>()
        .map(AsOfPoint::Generation)
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid as_of generation: \"{raw}\"")))
}

fn parse_search_path(raw: &str) -> RdbResult<Vec<String>> {
    let mut paths = Vec::new();
    let mut chars = raw.chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut entry = String::new();
        let mut quoted = false;
        let mut trailing_ws = 0usize;
        while let Some(&ch) = chars.peek() {
            if quoted {
                chars.next();
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        entry.push('"');
                        chars.next();
                    } else {
                        quoted = false;
                    }
                } else {
                    entry.push(ch);
                }
                trailing_ws = 0;
            } else if ch == ',' {
                chars.next();
                break;
            } else if ch == '"' {
                chars.next();
                quoted = true;
                trailing_ws = 0;
            } else {
                chars.next();
                if ch.is_whitespace() {
                    trailing_ws += ch.len_utf8();
                } else {
                    trailing_ws = 0;
                }
                entry.push(ch);
            }
        }
        if quoted {
            return Err(RdbError::syntax(
                "unterminated quoted schema in search_path",
            ));
        }
        entry.truncate(entry.len() - trailing_ws);
        if !entry.is_empty() {
            paths.push(entry);
        }
    }
    if paths.is_empty() {
        return Err(RdbError::feature_not_supported(
            "empty search_path is not supported",
        ));
    }
    Ok(paths)
}

fn apply_session_kv(key: &str, val: &str, session: &mut RdbSessionContext) -> RdbResult<()> {
    match key.to_ascii_lowercase().as_str() {
        "search_path" => {
            let paths = parse_search_path(val)?;
            session.apply_set_assignment("search_path", &paths);
        }
        "branch" => {
            session.branch = (!val.is_empty()).then(|| val.to_owned());
        }
        "as_of" => {
            session.as_of = Some(parse_as_of_generation(val)?);
        }
        other => {
            session.params.insert(other.to_owned(), val.to_owned());
        }
    }
    Ok(())
}
