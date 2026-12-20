//! Zero-allocation SQL token cursor shared by gateway preflight and `crates/rdb`.

use super::{RdbError, RdbResult};

/// Borrowed lexical token produced by [`SqlCursor::next_token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlToken<'a> {
    Word(&'a str),
    QuotedIdent(&'a str),
    StringLit { raw: &'a str, escaped: bool },
    DollarString { tag: &'a str, body: &'a str },
    Param(&'a str),
    LParen,
    RParen,
    Comma,
    Dot,
    Semicolon,
    Other(&'a str),
}

impl SqlToken<'_> {
    pub fn is_kw(&self, kw: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(kw))
    }
}

/// Cursor-based SQL lexer handling trivia, `'...'`, `E'...'`, `"..."`, dollar strings,
/// `$N` placeholders, identifiers, and statement delimiters without heap allocation.
pub struct SqlCursor<'a> {
    sql: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SqlCursor<'a> {
    pub fn new(sql: &'a str) -> Self {
        Self {
            sql,
            bytes: sql.as_bytes(),
            pos: 0,
        }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn rest(&self) -> &'a str {
        &self.sql[self.pos..]
    }

    pub fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub fn advance(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.bytes.len());
    }

    /// Skip ASCII whitespace, `--` line comments, and nested `/* ... */` block comments.
    pub fn skip_trivia(&mut self) -> RdbResult<()> {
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
                        [] => return Err(RdbError::syntax("unterminated block comment")),
                        _ => self.pos += 1,
                    }
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn scan_string_lit(&mut self, escaped: bool) -> RdbResult<SqlToken<'a>> {
        self.pos += 1;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if escaped && b == b'\\' {
                self.pos += 1;
                let ch = self.sql[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| RdbError::syntax("unterminated string literal"))?;
                self.pos += ch.len_utf8();
            } else if b == b'\'' {
                if self.bytes.get(self.pos + 1) == Some(&b'\'') {
                    self.pos += 2;
                } else {
                    let raw = &self.sql[start..self.pos];
                    self.pos += 1;
                    return Ok(SqlToken::StringLit { raw, escaped });
                }
            } else {
                let ch = self.sql[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| RdbError::syntax("unterminated string literal"))?;
                self.pos += ch.len_utf8();
            }
        }
        Err(RdbError::syntax("unterminated string literal"))
    }

    fn scan_quoted_ident(&mut self) -> RdbResult<SqlToken<'a>> {
        self.pos += 1;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                if self.bytes.get(self.pos + 1) == Some(&b'"') {
                    self.pos += 2;
                } else {
                    let raw = &self.sql[start..self.pos];
                    self.pos += 1;
                    if raw.is_empty() {
                        return Err(RdbError::syntax("zero-length delimited identifier"));
                    }
                    return Ok(SqlToken::QuotedIdent(raw));
                }
            } else {
                let ch = self.sql[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| RdbError::syntax("unterminated quoted identifier"))?;
                self.pos += ch.len_utf8();
            }
        }
        Err(RdbError::syntax("unterminated quoted identifier"))
    }

    /// Return the next token, or `Ok(None)` at EOF.
    pub fn next_token(&mut self) -> RdbResult<Option<SqlToken<'a>>> {
        self.skip_trivia()?;
        let Some(&b) = self.bytes.get(self.pos) else {
            return Ok(None);
        };
        let escaped = matches!(b, b'E' | b'e') && self.bytes.get(self.pos + 1) == Some(&b'\'');
        if b == b'\'' || escaped {
            if escaped {
                self.pos += 1;
            }
            return self.scan_string_lit(escaped).map(Some);
        }
        if b == b'"' {
            return self.scan_quoted_ident().map(Some);
        }
        if b == b'$' {
            let start = self.pos;
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                let num_start = self.pos;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
                return Ok(Some(SqlToken::Param(&self.sql[num_start..self.pos])));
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
                let rel = rest.find(tag).ok_or_else(|| {
                    RdbError::syntax(format!("unterminated {tag} dollar-quoted string"))
                })?;
                let body = &rest[..rel];
                self.pos += 1 + rel + tag.len();
                return Ok(Some(SqlToken::DollarString { tag, body }));
            }
            return Ok(Some(SqlToken::Other(&self.sql[start..self.pos])));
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
            return Ok(Some(SqlToken::Word(&self.sql[start..self.pos])));
        }
        let start = self.pos;
        let step = self.sql[self.pos..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        self.pos += step;
        let tok = match b {
            b'(' => SqlToken::LParen,
            b')' => SqlToken::RParen,
            b',' => SqlToken::Comma,
            b'.' => SqlToken::Dot,
            b';' => SqlToken::Semicolon,
            _ => SqlToken::Other(&self.sql[start..self.pos]),
        };
        Ok(Some(tok))
    }
}

/// Unescape the raw body of a `'...'` or `E'...'` literal scanned by [`SqlCursor`].
pub fn decode_string_lit(raw: &str, escaped: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if escaped && ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else if ch == '\'' {
            let _ = chars.next();
            out.push('\'');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Unescape the raw body of a `"..."` identifier scanned by [`SqlCursor`].
pub fn decode_quoted_ident(raw: &str) -> String {
    if raw.contains("\"\"") {
        raw.replace("\"\"", "\"")
    } else {
        raw.to_owned()
    }
}
