//! Recursive-descent parser for condition, filter, key, projection, and update expressions.

mod condition;
mod update;

use super::{
    ast::{AttrPath, ConditionNode, PathSegment, UpdatePlan},
    lexer::{Token, TokenKind, tokenize},
};
use contracts::table::{AttributeValue, MAX_ATTRIBUTE_DEPTH, MAX_EXPR_DEPTH};
use model::{Error, Result};
use std::collections::BTreeMap;

/// Parses a `ConditionExpression`, `FilterExpression`, or `KeyConditionExpression`.
pub fn parse_condition(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<ConditionNode> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        names,
        values,
        depth: 0,
    };
    let node = parser.parse_or()?;
    parser.expect_eof()?;
    Ok(node)
}

/// Parses an `UpdateExpression` (`SET`, `REMOVE`, `ADD`, `DELETE`) and validates path disjointness.
pub fn parse_update(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<UpdatePlan> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        names,
        values,
        depth: 0,
    };
    let plan = parser.parse_update_plan()?;
    parser.expect_eof()?;
    update::validate_disjoint_update_paths(&plan)?;
    Ok(plan)
}

/// Parses a `ProjectionExpression` (`path1, path2, ...`).
pub fn parse_projection(expr: &str, names: &BTreeMap<String, String>) -> Result<Vec<AttrPath>> {
    let empty_values = BTreeMap::new();
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        names,
        values: &empty_values,
        depth: 0,
    };
    let mut paths = Vec::new();
    loop {
        paths.push(parser.parse_attr_path()?);
        if parser.eat_kind(&TokenKind::Comma) {
            continue;
        }
        break;
    }
    parser.expect_eof()?;
    Ok(paths)
}

pub(super) struct Parser<'a> {
    pub(super) tokens: &'a [Token],
    pub(super) pos: usize,
    pub(super) names: &'a BTreeMap<String, String>,
    pub(super) values: &'a BTreeMap<String, AttributeValue>,
    pub(super) depth: usize,
}

impl<'a> Parser<'a> {
    pub(super) fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    pub(super) fn peek_next(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos + 1)
    }

    pub(super) fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    pub(super) fn expect_eof(&self) -> Result<()> {
        if self.pos < self.tokens.len() {
            return Err(Error::InvalidArgument(
                "unexpected trailing tokens in expression".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(Error::InvalidArgument(
                format!("expression nesting exceeds max depth of {MAX_EXPR_DEPTH}").into(),
            ));
        }
        Ok(())
    }

    pub(super) fn leave(&mut self) {
        self.depth -= 1;
    }

    pub(super) fn eat_kind(&mut self, expected: &TokenKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub(super) fn expect_kind(&mut self, expected: &TokenKind, msg: &'static str) -> Result<()> {
        if self.eat_kind(expected) {
            Ok(())
        } else {
            Err(Error::InvalidArgument(msg.into()))
        }
    }

    pub(super) fn peek_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token { kind: TokenKind::Ident(s), .. }) if s.eq_ignore_ascii_case(kw))
    }

    pub(super) fn eat_keyword(&mut self, kw: &str) -> bool {
        if self.peek_keyword(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub(super) fn peek_func_call(&self, name: &str) -> bool {
        matches!(
            (self.peek(), self.peek_next()),
            (
                Some(Token { kind: TokenKind::Ident(s), .. }),
                Some(Token { kind: TokenKind::LParen, .. })
            ) if s.eq_ignore_ascii_case(name)
        )
    }

    pub(super) fn resolve_attr_name(&self, placeholder: &str) -> Result<String> {
        self.names
            .get(placeholder)
            .cloned()
            .ok_or(Error::InvalidArgument(
                "expression attribute name placeholder not found".into(),
            ))
    }

    pub(super) fn check_attr_value(&self, placeholder: &str) -> Result<String> {
        if !self.values.contains_key(placeholder) {
            return Err(Error::InvalidArgument(
                "expression attribute value placeholder not found".into(),
            ));
        }
        Ok(placeholder.to_owned())
    }

    pub(super) fn parse_attr_path(&mut self) -> Result<AttrPath> {
        let first = self.parse_attr_name_segment()?;
        let mut segments = vec![PathSegment::Attr(first)];
        loop {
            if self.eat_kind(&TokenKind::Dot) {
                let name = self.parse_attr_name_segment()?;
                segments.push(PathSegment::Attr(name));
            } else if self.eat_kind(&TokenKind::LBracket) {
                let idx = match self.next() {
                    Some(Token {
                        kind: TokenKind::Int(i),
                        ..
                    }) => *i,
                    _ => {
                        return Err(Error::InvalidArgument(
                            "expected non-negative integer list index".into(),
                        ));
                    }
                };
                self.expect_kind(&TokenKind::RBracket, "expected ']' after list index")?;
                segments.push(PathSegment::Index(idx));
            } else {
                break;
            }
            if segments.len() > MAX_ATTRIBUTE_DEPTH {
                return Err(Error::InvalidArgument(
                    "attribute path exceeds max nesting depth of 32".into(),
                ));
            }
        }
        Ok(AttrPath(segments))
    }

    fn parse_attr_name_segment(&mut self) -> Result<String> {
        let tok = self.next().ok_or(Error::InvalidArgument(
            "expected attribute name in path".into(),
        ))?;
        match &tok.kind {
            TokenKind::AttrName(placeholder) => self.resolve_attr_name(placeholder),
            TokenKind::Ident(ident) => {
                if is_reserved_clause_keyword(ident) {
                    return Err(Error::InvalidArgument(
                        "reserved keyword used as unescaped attribute name".into(),
                    ));
                }
                Ok(ident.clone())
            }
            _ => Err(Error::InvalidArgument(
                "expected attribute name in path".into(),
            )),
        }
    }
}

fn is_reserved_clause_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("AND")
        || ident.eq_ignore_ascii_case("OR")
        || ident.eq_ignore_ascii_case("NOT")
        || ident.eq_ignore_ascii_case("BETWEEN")
        || ident.eq_ignore_ascii_case("IN")
        || ident.eq_ignore_ascii_case("SET")
        || ident.eq_ignore_ascii_case("REMOVE")
        || ident.eq_ignore_ascii_case("ADD")
        || ident.eq_ignore_ascii_case("DELETE")
}

