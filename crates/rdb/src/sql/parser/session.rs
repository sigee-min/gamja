//! SQL transaction control options (`BEGIN`/`START`) and `SET` parsing.

use super::Parser;
use crate::sql::{ast::Statement, token::Token};
use contracts::rdb::{RdbError, RdbIsolationLevel, RdbResult};

impl Parser<'_> {
    pub(super) fn parse_begin_options(&mut self) -> RdbResult<Statement> {
        let mut isolation = None;
        let mut read_only = false;
        let mut seen_mode = false;
        loop {
            let had_comma = seen_mode && self.consume_if(&Token::Comma);
            if self.consume_kw("ISOLATION") {
                self.expect_kw("LEVEL")?;
                isolation = Some(if self.consume_kw("READ") {
                    if self.consume_kw("COMMITTED") || self.consume_kw("UNCOMMITTED") {
                        RdbIsolationLevel::ReadCommitted
                    } else {
                        return Err(RdbError::syntax("expected COMMITTED after READ"));
                    }
                } else if self.consume_kw("REPEATABLE") {
                    self.expect_kw("READ")?;
                    RdbIsolationLevel::RepeatableRead
                } else if self.consume_kw("SERIALIZABLE") {
                    RdbIsolationLevel::Serializable
                } else {
                    return Err(RdbError::syntax("unsupported isolation level"));
                });
            } else if self.consume_kw("READ") {
                read_only = self.parse_read_mode()?;
            } else if had_comma {
                return Err(RdbError::syntax(format!(
                    "expected transaction mode after ',', found {:?}",
                    self.peek()
                )));
            } else {
                break;
            }
            seen_mode = true;
        }
        Ok(Statement::Begin {
            isolation,
            read_only,
        })
    }

    pub(super) fn parse_set(&mut self) -> RdbResult<Statement> {
        let start = self.pos;
        if self.consume_kw("TRANSACTION") && self.consume_kw("READ") {
            return self
                .parse_read_mode()
                .map(Statement::SetTransactionReadOnly);
        }
        self.pos = start;
        let local = self.consume_kw("LOCAL");
        let _ = !local && self.consume_kw("SESSION");
        let name = self.expect_ident()?;
        if !self.consume_if(&Token::Eq) && !self.consume_kw("TO") {
            return Err(RdbError::syntax(format!(
                "expected '=' or TO after SET parameter '{name}', found {:?}",
                self.peek()
            )));
        }
        let mut values = Vec::new();
        loop {
            let value = match self.advance() {
                Token::StringLit(s) | Token::Ident(s) | Token::QuotedIdent(s) => s,
                Token::IntLit(n) => n.to_string(),
                Token::FloatLit(f) => f.to_string(),
                sign @ (Token::Plus | Token::Minus) => {
                    let prefix = if sign == Token::Minus { "-" } else { "+" };
                    match self.advance() {
                        Token::IntLit(n) => format!("{prefix}{n}"),
                        Token::FloatLit(f) => format!("{prefix}{f}"),
                        other => {
                            return Err(RdbError::syntax(format!(
                                "expected numeric literal after '{prefix}', found {other:?}"
                            )));
                        }
                    }
                }
                other => {
                    return Err(RdbError::syntax(format!(
                        "expected value in SET assignment, found {other:?}"
                    )));
                }
            };
            values.push(value);
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        self.set_values = Some(values.clone());
        Ok(Statement::Set {
            name,
            value: values.join(", "),
            local,
        })
    }

    fn parse_read_mode(&mut self) -> RdbResult<bool> {
        if self.consume_kw("ONLY") {
            Ok(true)
        } else if self.consume_kw("WRITE") {
            Ok(false)
        } else {
            Err(RdbError::syntax("expected ONLY or WRITE after READ"))
        }
    }
}
