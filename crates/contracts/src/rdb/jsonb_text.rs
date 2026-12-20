//! Zero-dependency RFC 8259 JSON parser and `jsonb` text/binary validators shared across `rdb`
//! and gateways.

use super::{RdbError, RdbResult};
use std::fmt::Write;

const MAX_JSONB_DEPTH: usize = 64;

#[derive(Clone, Debug)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn to_json_string(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(b) => if *b { "true" } else { "false" }.into(),
            Self::Number(n) => n.clone(),
            Self::Str(s) => format!("\"{}\"", escape_json(s)),
            Self::Array(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_json_string).collect();
                format!("[{}]", parts.join(","))
            }
            Self::Object(pairs) => {
                let parts: Vec<String> = pairs
                    .iter()
                    .map(|(k, v)| format!("\"{}\":{}", escape_json(k), v.to_json_string()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }

    pub fn to_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
            Self::Number(n) => Some(n.clone()),
            Self::Str(s) => Some(s.clone()),
            Self::Array(_) | Self::Object(_) => Some(self.to_json_string()),
        }
    }
}

fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Validate a JSONB text representation with the canonical RFC 8259 grammar without lossy
/// reserialization.
pub fn validate_jsonb(raw: &str) -> RdbResult<String> {
    let _ = parse_json(raw)?;
    Ok(raw
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        .to_owned())
}

/// Validate a PostgreSQL binary `jsonb` wire payload (version byte `1` followed by UTF-8 JSON).
pub fn parse_jsonb_binary(bytes: &[u8]) -> RdbResult<String> {
    if bytes.first() != Some(&1) {
        return Err(RdbError::invalid_text_rep(
            "unsupported binary jsonb version",
        ));
    }
    let s = std::str::from_utf8(&bytes[1..])
        .map_err(|_| RdbError::invalid_text_rep("invalid binary jsonb UTF-8"))?;
    validate_jsonb(s)
}

/// Parse a JSON text document into [`JsonVal`] using the canonical RFC 8259 grammar.
pub fn parse_json(src: &str) -> RdbResult<JsonVal> {
    let mut p = JsonParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(RdbError::invalid_text_rep("trailing characters in jsonb"));
    }
    Ok(v)
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && is_json_ws(self.bytes[self.pos]) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> RdbResult<JsonVal> {
        if depth > MAX_JSONB_DEPTH {
            return Err(RdbError::invalid_text_rep("jsonb nesting depth exceeded"));
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(RdbError::invalid_text_rep("unexpected end of jsonb"));
        }
        match self.bytes[self.pos] {
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => Ok(JsonVal::Number(self.parse_number()?)),
            _ => Err(RdbError::invalid_text_rep("invalid jsonb token")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> RdbResult<JsonVal> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(RdbError::invalid_text_rep("invalid jsonb literal"))
        }
    }

    fn parse_hex4(&mut self) -> RdbResult<u16> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| RdbError::invalid_text_rep("unterminated jsonb unicode escape"))?;
            let d = model::hex::nibble(b)
                .ok_or_else(|| RdbError::invalid_text_rep("invalid jsonb unicode escape"))?;
            self.pos += 1;
            val = (val << 4) | u16::from(d);
        }
        Ok(val)
    }

    fn parse_unicode_escape(&mut self) -> RdbResult<char> {
        let code = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err(RdbError::invalid_text_rep(
                    "missing low surrogate in jsonb string",
                ));
            }
            self.pos += 2;
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(RdbError::invalid_text_rep(
                    "invalid low surrogate in jsonb string",
                ));
            }
            let cp = 0x10000 + (u32::from(code - 0xD800) << 10) + u32::from(low - 0xDC00);
            char::from_u32(cp)
                .ok_or_else(|| RdbError::invalid_text_rep("invalid jsonb unicode scalar"))
        } else if (0xDC00..=0xDFFF).contains(&code) {
            Err(RdbError::invalid_text_rep(
                "unexpected low surrogate in jsonb string",
            ))
        } else {
            char::from_u32(u32::from(code))
                .ok_or_else(|| RdbError::invalid_text_rep("invalid jsonb unicode scalar"))
        }
    }

    fn parse_string(&mut self) -> RdbResult<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(RdbError::invalid_text_rep("expected jsonb string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| RdbError::invalid_text_rep("unterminated jsonb escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'u' => out.push(self.parse_unicode_escape()?),
                    _ => return Err(RdbError::invalid_text_rep("unsupported jsonb escape")),
                }
            } else if b < 0x20 {
                return Err(RdbError::invalid_text_rep(
                    "unescaped control character in jsonb string",
                ));
            } else {
                let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(RdbError::invalid_text_rep("unterminated jsonb string"))
    }

    fn parse_number(&mut self) -> RdbResult<String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(RdbError::invalid_text_rep("invalid jsonb number")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(RdbError::invalid_text_rep("invalid jsonb number fraction"));
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(RdbError::invalid_text_rep("invalid jsonb number exponent"));
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_array(&mut self, depth: usize) -> RdbResult<JsonVal> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(RdbError::invalid_text_rep("expected ',' or ']' in jsonb")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> RdbResult<JsonVal> {
        self.pos += 1;
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(RdbError::invalid_text_rep("expected ':' in jsonb object"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(pairs));
                }
                _ => return Err(RdbError::invalid_text_rep("expected ',' or '}' in jsonb")),
            }
        }
    }
}
