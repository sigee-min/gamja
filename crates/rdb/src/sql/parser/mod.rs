//! Pure-Rust recursive-descent SQL parser entry point and token cursor helpers.

mod ddl;
mod dml;
mod expr;
mod session;
mod types;

use super::{
    ast::{Expr, Statement},
    token::{Token, tokenize},
};
use contracts::rdb::{
    RdbError, RdbResult,
    copy::{CopyDirection, parse_copy_after_keyword},
    sql_token::SqlCursor,
};

/// Parse one SQL string into a [`Statement`], resolving omitted DDL `REFERENCES`
/// schemas to `public`.
pub fn parse_sql(sql: &str) -> RdbResult<Statement> {
    parse_sql_in_schema(sql, "public")
}

/// Parse one SQL string into a [`Statement`] plus the raw value list for `SET`
/// statements, preserving quoted commas and identifier boundaries without re-splitting.
pub(crate) fn parse_sql_with_set_values(
    sql: &str,
    default_schema: &str,
) -> RdbResult<(Statement, Option<Vec<String>>)> {
    let mut cursor = SqlCursor::new(sql);
    let mut explains = 0usize;
    let first = loop {
        match cursor.next_token() {
            Ok(Some(t)) if t.is_kw("EXPLAIN") => explains += 1,
            Ok(tok) => break tok,
            Err(_) => break None,
        }
    };
    if first.is_some_and(|t| t.is_kw("COPY")) {
        let spec = parse_copy_after_keyword(&mut cursor)?;
        let mut stmt = Statement::Copy {
            schema: spec.schema,
            table: spec.table,
            columns: spec.columns,
            from_stdin: spec.direction == CopyDirection::FromStdin,
            format: spec.format,
            delimiter: spec.delimiter,
            header: spec.header,
        };
        for _ in 0..explains {
            stmt = Statement::Explain(Box::new(stmt));
        }
        return Ok((stmt, None));
    }
    let tokens = tokenize(sql)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        default_schema,
        set_values: None,
    };
    if (parser.peek() == &Token::Eof || parser.consume_if(&Token::Semicolon))
        && parser.peek() == &Token::Eof
    {
        return Ok((Statement::Empty, None));
    }
    let stmt = parser.parse_statement()?;
    while parser.consume_if(&Token::Semicolon) {}
    if parser.peek() != &Token::Eof {
        return Err(RdbError::syntax(format!(
            "unexpected trailing token {:?}",
            parser.peek()
        )));
    }
    Ok((stmt, parser.set_values))
}

/// Parse one SQL string into a [`Statement`], resolving omitted DDL `REFERENCES`
/// schemas against `default_schema`.
pub(crate) fn parse_sql_in_schema(sql: &str, default_schema: &str) -> RdbResult<Statement> {
    parse_sql_with_set_values(sql, default_schema).map(|(stmt, _)| stmt)
}

/// Parse a standalone SQL expression (for column `DEFAULT` and `CHECK` evaluation).
pub fn parse_expr_str(raw: &str) -> RdbResult<super::ast::Expr> {
    let tokens = tokenize(raw)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        default_schema: "public",
        set_values: None,
    };
    let e = parser.parse_expr()?;
    if parser.peek() != &Token::Eof {
        return Err(RdbError::syntax("unexpected trailing token in expression"));
    }
    Ok(e)
}

pub(super) struct Parser<'a> {
    pub(super) tokens: Vec<Token>,
    pub(super) pos: usize,
    pub(super) default_schema: &'a str,
    pub(super) set_values: Option<Vec<String>>,
}

impl Parser<'_> {
    pub(super) fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    pub(super) fn peek_at(&self, offset: usize) -> &Token {
        self.tokens.get(self.pos + offset).unwrap_or(&Token::Eof)
    }

    pub(super) fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    pub(super) fn consume_if(&mut self, expected: &Token) -> bool {
        if self.peek() == expected {
            self.advance();
            true
        } else {
            false
        }
    }

    pub(super) fn consume_kw(&mut self, kw: &str) -> bool {
        if self.peek().is_kw(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    pub(super) fn expect(&mut self, expected: &Token) -> RdbResult<()> {
        if self.peek() == expected {
            self.advance();
            Ok(())
        } else {
            Err(RdbError::syntax(format!(
                "expected {expected:?}, found {:?}",
                self.peek()
            )))
        }
    }

    pub(super) fn expect_kw(&mut self, kw: &str) -> RdbResult<()> {
        if self.consume_kw(kw) {
            Ok(())
        } else {
            Err(RdbError::syntax(format!(
                "expected keyword {kw}, found {:?}",
                self.peek()
            )))
        }
    }

    pub(super) fn expect_ident(&mut self) -> RdbResult<String> {
        match self.advance() {
            Token::Ident(s) => Ok(s.to_ascii_lowercase()),
            Token::QuotedIdent(s) => Ok(s),
            other => Err(RdbError::syntax(format!(
                "expected identifier, found {other:?}"
            ))),
        }
    }

    pub(super) fn parse_nonempty_expr_list_into(&mut self, exprs: &mut Vec<Expr>) -> RdbResult<()> {
        loop {
            exprs.push(self.parse_expr()?);
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn parse_qualified_name(&mut self) -> RdbResult<(Option<String>, String)> {
        let first = self.expect_ident()?;
        if self.consume_if(&Token::Dot) {
            let second = self.expect_ident()?;
            Ok((Some(first), second))
        } else {
            Ok((None, first))
        }
    }

    pub(super) fn parse_statement(&mut self) -> RdbResult<Statement> {
        let kw = match self.peek() {
            Token::Ident(s) => s.to_ascii_uppercase(),
            other => {
                return Err(RdbError::syntax(format!(
                    "unexpected statement token {other:?}"
                )));
            }
        };
        if matches!(kw.as_str(), "SELECT" | "WITH") {
            return Ok(Statement::Select(Box::new(self.parse_select()?)));
        }
        let tok = self.advance();
        match kw.as_str() {
            "BEGIN" => {
                let _ = self.consume_kw("TRANSACTION") || self.consume_kw("WORK");
                self.parse_begin_options()
            }
            "START" => {
                self.expect_kw("TRANSACTION")?;
                self.parse_begin_options()
            }
            "COMMIT" | "END" => {
                let _ = self.consume_kw("TRANSACTION") || self.consume_kw("WORK");
                Ok(Statement::Commit)
            }
            "ROLLBACK" | "ABORT" => {
                let _ = self.consume_kw("TRANSACTION") || self.consume_kw("WORK");
                if self.consume_kw("TO") {
                    let _ = self.consume_kw("SAVEPOINT");
                    return Ok(Statement::RollbackToSavepoint(self.expect_ident()?));
                }
                Ok(Statement::Rollback)
            }
            "SAVEPOINT" => Ok(Statement::Savepoint(self.expect_ident()?)),
            "RELEASE" => {
                let _ = self.consume_kw("SAVEPOINT");
                Ok(Statement::ReleaseSavepoint(self.expect_ident()?))
            }
            "CREATE" => self.parse_create(),
            "ALTER" => self.parse_alter(),
            "DROP" => self.parse_drop(),
            "TRUNCATE" => self.parse_truncate(),
            "GRANT" => self.parse_grant_or_revoke(true),
            "REVOKE" => self.parse_grant_or_revoke(false),
            "INSERT" => Ok(Statement::Insert(self.parse_insert()?)),
            "UPDATE" => Ok(Statement::Update(self.parse_update()?)),
            "DELETE" => Ok(Statement::Delete(self.parse_delete()?)),
            "EXPLAIN" => {
                if self.consume_kw("ANALYZE") {
                    return Err(RdbError::feature_not_supported(
                        "EXPLAIN ANALYZE is not supported",
                    ));
                }
                Ok(Statement::Explain(Box::new(self.parse_statement()?)))
            }
            "SET" => self.parse_set(),
            "SHOW" => Ok(Statement::Show(if self.consume_kw("TRANSACTION") {
                if self.consume_kw("ISOLATION") {
                    self.expect_kw("LEVEL")?;
                    "transaction_isolation".into()
                } else {
                    "transaction".into()
                }
            } else {
                self.expect_ident()?
            })),
            _ => Err(RdbError::syntax(format!(
                "unexpected statement token {tok:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests;
