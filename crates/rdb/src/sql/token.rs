//! Pure-Rust SQL lexer supporting PostgreSQL syntax, `$N` parameters, `::` casts,
//! JSONB `->`/`->>`, `pgvector` `<->`/`<=>`/`<#>`, string concat `||`, and comments.

use contracts::rdb::{
    RdbError, RdbErrorCode, RdbResult, parse_float8_text,
    sql_token::{SqlCursor, SqlToken, decode_quoted_ident, decode_string_lit},
};

/// Lexical token produced by [`tokenize`].
#[derive(Clone, Debug, PartialEq)]
pub enum Token {
    Ident(String),
    QuotedIdent(String),
    StringLit(String),
    IntLit(i64),
    FloatLit(f64),
    Param(usize),
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    DoubleColon,
    Concat,
    Arrow,
    ArrowText,
    VecL2,
    VecCosine,
    VecInner,
    Eof,
}

impl Token {
    pub fn is_kw(&self, kw: &str) -> bool {
        matches!(self, Self::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    pub fn as_ident(&self) -> Option<&str> {
        match self {
            Self::Ident(s) | Self::QuotedIdent(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Format an identifier inside double quotes, escaping embedded `"` as `""`.
    pub(crate) fn quote_ident(ident: &str) -> String {
        format!("\"{}\"", ident.replace('"', "\"\""))
    }

    /// Format a finite float as a SQL literal that preserves its floating-point token type.
    pub(crate) fn format_finite_float(f: f64) -> String {
        let s = f.to_string();
        if s.contains(['.', 'e', 'E']) {
            s
        } else {
            format!("{s}.0")
        }
    }

    pub fn to_sql(&self) -> String {
        match self {
            Self::Ident(s) => s.clone(),
            Self::QuotedIdent(s) => Self::quote_ident(s),
            Self::StringLit(s) => format!("'{}'", s.replace('\'', "''")),
            Self::IntLit(n) => n.to_string(),
            Self::FloatLit(f) if f.is_finite() => Self::format_finite_float(*f),
            Self::FloatLit(f) => f.to_string(),
            Self::Param(i) => format!("${i}"),
            Self::LParen => "(".into(),
            Self::RParen => ")".into(),
            Self::LBracket => "[".into(),
            Self::RBracket => "]".into(),
            Self::Comma => ",".into(),
            Self::Dot => ".".into(),
            Self::Star => "*".into(),
            Self::Plus => "+".into(),
            Self::Minus => "-".into(),
            Self::Slash => "/".into(),
            Self::Percent => "%".into(),
            Self::Eq => "=".into(),
            Self::NotEq => "!=".into(),
            Self::Lt => "<".into(),
            Self::LtEq => "<=".into(),
            Self::Gt => ">".into(),
            Self::GtEq => ">=".into(),
            Self::DoubleColon => "::".into(),
            Self::Concat => "||".into(),
            Self::Arrow => "->".into(),
            Self::ArrowText => "->>".into(),
            Self::VecL2 => "<->".into(),
            Self::VecCosine => "<=>".into(),
            Self::VecInner => "<#>".into(),
            Self::Semicolon => ";".into(),
            Self::Eof => String::new(),
        }
    }
}

/// Tokenize a PostgreSQL SQL string into a flat token stream ending with [`Token::Eof`].
pub fn tokenize(sql: &str) -> RdbResult<Vec<Token>> {
    let mut cursor = SqlCursor::new(sql);
    let mut tokens = Vec::with_capacity(32);

    loop {
        cursor.skip_trivia()?;
        let Some(b) = cursor.peek_byte() else {
            tokens.push(Token::Eof);
            return Ok(tokens);
        };

        if matches!(
            b,
            b'\''
                | b'"'
                | b'$'
                | b'('
                | b')'
                | b','
                | b';'
                | b'.'
                | b'_'
                | b'a'..=b'z'
                | b'A'..=b'Z'
        ) {
            let tok = match cursor.next_token()? {
                Some(SqlToken::StringLit { raw, escaped }) => {
                    Token::StringLit(decode_string_lit(raw, escaped))
                }
                Some(SqlToken::QuotedIdent(raw)) => Token::QuotedIdent(decode_quoted_ident(raw)),
                Some(SqlToken::DollarString { tag: "$$", body }) => {
                    Token::StringLit(body.to_owned())
                }
                Some(SqlToken::DollarString { .. }) => {
                    return Err(RdbError::syntax("unexpected '$' in SQL"));
                }
                Some(SqlToken::Param(raw)) => {
                    let idx = raw
                        .parse::<usize>()
                        .map_err(|_| RdbError::syntax("invalid parameter placeholder"))?;
                    if idx == 0 {
                        return Err(RdbError::syntax("parameter placeholders start at $1"));
                    }
                    Token::Param(idx)
                }
                Some(SqlToken::Word(w)) => Token::Ident(w.to_owned()),
                Some(SqlToken::LParen) => Token::LParen,
                Some(SqlToken::RParen) => Token::RParen,
                Some(SqlToken::Comma) => Token::Comma,
                Some(SqlToken::Semicolon) => Token::Semicolon,
                Some(SqlToken::Dot) => Token::Dot,
                Some(SqlToken::Other(_)) => {
                    return Err(RdbError::syntax("unexpected '$' in SQL"));
                }
                None => {
                    tokens.push(Token::Eof);
                    return Ok(tokens);
                }
            };
            tokens.push(tok);
            continue;
        }

        let rest = cursor.rest();
        let bytes = rest.as_bytes();

        // Numeric literal
        if b.is_ascii_digit() {
            let mut i = 0;
            let mut is_float = false;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                is_float = true;
                i += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw = &rest[..i];
            if is_float {
                let v = match parse_float8_text(raw, true) {
                    Ok(v) => v,
                    Err(err) if err.code == RdbErrorCode::InvalidTextRepresentation => {
                        return Err(RdbError::syntax(format!("invalid float literal '{raw}'")));
                    }
                    Err(err) => return Err(err),
                };
                tokens.push(Token::FloatLit(v));
            } else {
                let v = raw
                    .parse::<i64>()
                    .map_err(|_| RdbError::syntax(format!("invalid integer literal '{raw}'")))?;
                tokens.push(Token::IntLit(v));
            }
            cursor.advance(i);
            continue;
        }

        // Multi-character operators
        if bytes.len() >= 3 {
            let multi = match &bytes[..3] {
                b"<->" => Some(Token::VecL2),
                b"<=>" => Some(Token::VecCosine),
                b"<#>" => Some(Token::VecInner),
                b"->>" => Some(Token::ArrowText),
                _ => None,
            };
            if let Some(tok) = multi {
                tokens.push(tok);
                cursor.advance(3);
                continue;
            }
        }
        if bytes.len() >= 2 {
            let multi = match &bytes[..2] {
                b"::" => Some(Token::DoubleColon),
                b"||" => Some(Token::Concat),
                b"->" => Some(Token::Arrow),
                b"!=" | b"<>" => Some(Token::NotEq),
                b"<=" => Some(Token::LtEq),
                b">=" => Some(Token::GtEq),
                _ => None,
            };
            if let Some(tok) = multi {
                tokens.push(tok);
                cursor.advance(2);
                continue;
            }
        }

        // Single-character operators/brackets
        let tok = match b {
            b'[' => Token::LBracket,
            b']' => Token::RBracket,
            b'*' => Token::Star,
            b'+' => Token::Plus,
            b'-' => Token::Minus,
            b'/' => Token::Slash,
            b'%' => Token::Percent,
            b'=' => Token::Eq,
            b'<' => Token::Lt,
            b'>' => Token::Gt,
            other => {
                return Err(RdbError::syntax(format!(
                    "unexpected character '{}' in SQL",
                    other as char
                )));
            }
        };
        tokens.push(tok);
        cursor.advance(1);
    }
}
