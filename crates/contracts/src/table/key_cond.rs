//! Canonical `KeyConditionExpression` partition-key equality extractor.
//!
//! Single Source of Truth (SSOT) shared by `QueryReq` shard routing (`contracts::table::expr`)
//! and gateway `dynamodb:LeadingKeys` authorization (`apps/gw-table/src/leading_keys.rs`).
//! Resolves `#alias` attribute names before matching the effective partition key so aliases
//! whose text contains the partition-key name (e.g. `#tenant -> id`) never collide with the
//! real partition key.

use super::expr::{MAX_EXPR_BYTES, MAX_EXPR_DEPTH};

/// Extract the expression attribute value token (e.g. `:pk`) bound by an equality predicate
/// to `pk_name` in a DynamoDB `KeyConditionExpression`.
///
/// Resolves `#alias` references via `resolve_alias` before comparing against `pk_name`,
/// handling parenthesized clauses, `AND` conjunctions (at most two clauses), reversed
/// `:val = pk` comparisons, `BETWEEN`, and `begins_with`.
///
/// Returns `None` if the expression is malformed, contains an unresolved `#alias`, uses a
/// non-equality operator on `pk_name`, or has zero or duplicate partition-key equalities.
pub fn extract_key_condition_pk_value_token<'a, 'b, F>(
    expr: &'a str,
    pk_name: &str,
    resolve_alias: F,
) -> Option<&'a str>
where
    F: Fn(&str) -> Option<&'b str>,
{
    let tokens = tokenize_key_condition(expr)?;
    let mut parser = KeyCondParser {
        tokens: &tokens,
        pos: 0,
        resolve_alias,
        pk_name,
    };
    let mut clauses = Vec::with_capacity(2);
    parser.parse_expr(&mut clauses, 1)?;
    if parser.pos != parser.tokens.len() || clauses.len() > 2 {
        return None;
    }

    let mut pk_value_token = None;
    for clause in clauses {
        if let KeyClause::PkEq(val_token) = clause {
            if pk_value_token.is_some() {
                return None;
            }
            pk_value_token = Some(val_token);
        }
    }
    pk_value_token
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Ident(&'a str),
    AttrName(&'a str),
    AttrValue(&'a str),
    Eq,
    Cmp,
    LParen,
    RParen,
    Comma,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyClause<'a> {
    PkEq(&'a str),
    Other,
}

fn tokenize_key_condition(input: &str) -> Option<Vec<Token<'_>>> {
    if input.is_empty() || input.len() > MAX_EXPR_BYTES {
        return None;
    }
    let bytes = input.as_bytes();
    let mut idx = 0;
    let mut tokens = Vec::new();
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let b = bytes[idx];
        let token = match b {
            b'(' => {
                idx += 1;
                Token::LParen
            }
            b')' => {
                idx += 1;
                Token::RParen
            }
            b',' => {
                idx += 1;
                Token::Comma
            }
            b'=' => {
                if bytes.get(idx + 1) == Some(&b'=') {
                    return None;
                }
                idx += 1;
                Token::Eq
            }
            b'<' => {
                idx += if matches!(bytes.get(idx + 1), Some(b'=' | b'>')) {
                    2
                } else {
                    1
                };
                Token::Cmp
            }
            b'>' => {
                idx += if bytes.get(idx + 1) == Some(&b'=') {
                    2
                } else {
                    1
                };
                Token::Cmp
            }
            b'#' | b':' => {
                let start = idx;
                idx += 1;
                let body_start = idx;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                if idx == body_start {
                    return None;
                }
                let slice = &input[start..idx];
                if b == b'#' {
                    Token::AttrName(slice)
                } else {
                    Token::AttrValue(slice)
                }
            }
            _ if is_ident_start(b) => {
                let start = idx;
                idx += 1;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                Token::Ident(&input[start..idx])
            }
            _ => return None,
        };
        tokens.push(token);
    }
    (!tokens.is_empty()).then_some(tokens)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_reserved_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("AND")
        || ident.eq_ignore_ascii_case("OR")
        || ident.eq_ignore_ascii_case("NOT")
        || ident.eq_ignore_ascii_case("BETWEEN")
}

struct KeyCondParser<'a, 'p, 't, F> {
    tokens: &'t [Token<'a>],
    pos: usize,
    resolve_alias: F,
    pk_name: &'p str,
}

impl<'a, 'p, 't, 'b, F> KeyCondParser<'a, 'p, 't, F>
where
    F: Fn(&str) -> Option<&'b str>,
{
    fn peek(&self) -> Option<Token<'a>> {
        self.tokens.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<Token<'a>> {
        let tok = self.peek()?;
        self.pos += 1;
        Some(tok)
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        if let Some(Token::Ident(ident)) = self.peek()
            && ident.eq_ignore_ascii_case(kw)
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn parse_attr_is_pk(&mut self) -> Option<bool> {
        match self.next()? {
            Token::AttrName(alias) => (self.resolve_alias)(alias).map(|name| name == self.pk_name),
            Token::Ident(ident) if !is_reserved_keyword(ident) => Some(ident == self.pk_name),
            _ => None,
        }
    }

    fn expect_attr_value(&mut self) -> Option<&'a str> {
        match self.next()? {
            Token::AttrValue(val) => Some(val),
            _ => None,
        }
    }

    fn parse_expr(&mut self, out: &mut Vec<KeyClause<'a>>, depth: usize) -> Option<()> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        self.parse_clause(out, depth)?;
        while self.eat_keyword("AND") {
            self.parse_clause(out, depth)?;
        }
        Some(())
    }

    fn parse_clause(&mut self, out: &mut Vec<KeyClause<'a>>, depth: usize) -> Option<()> {
        match self.peek()? {
            Token::LParen => {
                self.pos += 1;
                self.parse_expr(out, depth + 1)?;
                if self.next() != Some(Token::RParen) {
                    return None;
                }
                Some(())
            }
            Token::Ident(fn_name)
                if fn_name.eq_ignore_ascii_case("begins_with")
                    && self.tokens.get(self.pos + 1) == Some(&Token::LParen) =>
            {
                self.pos += 2;
                let is_pk = self.parse_attr_is_pk()?;
                if self.next() != Some(Token::Comma) {
                    return None;
                }
                let _prefix = self.expect_attr_value()?;
                if self.next() != Some(Token::RParen) {
                    return None;
                }
                if is_pk {
                    return None;
                }
                out.push(KeyClause::Other);
                Some(())
            }
            Token::AttrValue(val_token) => {
                self.pos += 1;
                let is_eq = match self.next()? {
                    Token::Eq => true,
                    Token::Cmp => false,
                    _ => return None,
                };
                let is_pk = self.parse_attr_is_pk()?;
                out.push(Self::classify_compare(is_pk, is_eq, val_token)?);
                Some(())
            }
            Token::AttrName(_) | Token::Ident(_) => {
                let is_pk = self.parse_attr_is_pk()?;
                if self.eat_keyword("BETWEEN") {
                    let _low = self.expect_attr_value()?;
                    if !self.eat_keyword("AND") {
                        return None;
                    }
                    let _high = self.expect_attr_value()?;
                    if is_pk {
                        return None;
                    }
                    out.push(KeyClause::Other);
                    return Some(());
                }
                let is_eq = match self.next()? {
                    Token::Eq => true,
                    Token::Cmp => false,
                    _ => return None,
                };
                let val_token = self.expect_attr_value()?;
                out.push(Self::classify_compare(is_pk, is_eq, val_token)?);
                Some(())
            }
            _ => None,
        }
    }

    fn classify_compare(is_pk: bool, is_eq: bool, val_token: &'a str) -> Option<KeyClause<'a>> {
        if is_pk {
            is_eq.then_some(KeyClause::PkEq(val_token))
        } else {
            Some(KeyClause::Other)
        }
    }
}

