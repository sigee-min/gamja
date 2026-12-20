//! Recursive-descent parser for SQL DDL statements (`DATABASE`, `SCHEMA`, `TABLE`,
//! `INDEX`, `EXTENSION`, `ROLE`, `GRANT`, `REVOKE`).

mod index;
mod table;

use super::Parser;
use crate::{
    catalog::ExtensionMeta,
    sql::{
        ast::{AlterTableAction, Statement},
        token::Token,
    },
};
use contracts::rdb::{RdbError, RdbResult};

struct RoleOptions {
    name: String,
    can_login: Option<bool>,
    is_superuser: Option<bool>,
    password: Option<String>,
}

impl Parser<'_> {
    pub(super) fn parse_create(&mut self) -> RdbResult<Statement> {
        if self.consume_kw("DATABASE") {
            return self.parse_create_database();
        }
        if self.consume_kw("SCHEMA") {
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.expect_ident()?;
            return Ok(Statement::CreateSchema {
                name,
                if_not_exists,
            });
        }
        if self.consume_kw("TABLE") {
            return self.parse_create_table();
        }
        let unique = self.consume_kw("UNIQUE");
        if self.consume_kw("INDEX") {
            return self.parse_create_index(unique);
        }
        if unique {
            return Err(RdbError::syntax("expected INDEX after CREATE UNIQUE"));
        }
        if self.consume_kw("EXTENSION") {
            let if_not_exists = self.parse_if_not_exists()?;
            let name = self.expect_ident()?;
            if self.consume_kw("WITH") {
                self.expect_kw("SCHEMA")?;
                let schema = self.expect_ident()?;
                let supported = ExtensionMeta::supported(&name.to_ascii_lowercase())?;
                if schema != supported.schema {
                    return Err(RdbError::feature_not_supported(format!(
                        "extension \"{name}\" cannot be installed in schema \"{schema}\"; only \"{}\" is supported",
                        supported.schema
                    )));
                }
            }
            return Ok(Statement::CreateExtension {
                name,
                if_not_exists,
            });
        }
        let is_user = self.consume_kw("USER");
        if is_user || self.consume_kw("ROLE") {
            let opts = self.parse_role_options()?;
            return Ok(Statement::CreateRole {
                name: opts.name,
                can_login: opts.can_login.unwrap_or(is_user),
                is_superuser: opts.is_superuser.unwrap_or(false),
                password: opts.password,
            });
        }
        Err(RdbError::syntax(format!(
            "unsupported CREATE target {:?}",
            self.peek()
        )))
    }

    pub(super) fn parse_alter(&mut self) -> RdbResult<Statement> {
        if self.consume_kw("TABLE") {
            let (schema, name) = self.parse_qualified_name()?;
            let action = if self.consume_kw("ADD") {
                if self.consume_kw("CONSTRAINT") {
                    AlterTableAction::AddConstraint(self.parse_table_constraint(true)?)
                } else {
                    let _ = self.consume_kw("COLUMN");
                    let if_not_exists = self.parse_if_not_exists()?;
                    let (column, constraints) = self.parse_column_def()?;
                    AlterTableAction::AddColumn {
                        column,
                        constraints,
                        if_not_exists,
                    }
                }
            } else if self.consume_kw("DROP") {
                let _ = self.consume_kw("COLUMN");
                let if_exists = self.parse_if_exists()?;
                AlterTableAction::DropColumn {
                    name: self.expect_ident()?,
                    if_exists,
                }
            } else if self.consume_kw("RENAME") {
                if self.consume_kw("TO") {
                    AlterTableAction::RenameTable(self.expect_ident()?)
                } else {
                    let _ = self.consume_kw("COLUMN");
                    let old = self.expect_ident()?;
                    self.expect_kw("TO")?;
                    let new = self.expect_ident()?;
                    AlterTableAction::RenameColumn { old, new }
                }
            } else {
                return Err(RdbError::syntax("unsupported ALTER TABLE action"));
            };
            return Ok(Statement::AlterTable {
                schema,
                name,
                action,
            });
        }
        if self.consume_kw("ROLE") || self.consume_kw("USER") {
            let opts = self.parse_role_options()?;
            return Ok(Statement::AlterRole {
                name: opts.name,
                can_login: opts.can_login,
                is_superuser: opts.is_superuser,
                password: opts.password,
            });
        }
        Err(RdbError::syntax("unsupported ALTER statement"))
    }

    pub(super) fn parse_drop(&mut self) -> RdbResult<Statement> {
        if self.consume_kw("DATABASE") {
            let if_exists = self.parse_if_exists()?;
            let name = self.expect_ident()?;
            return Ok(Statement::DropDatabase { name, if_exists });
        }
        if self.consume_kw("SCHEMA") {
            let if_exists = self.parse_if_exists()?;
            let name = self.expect_ident()?;
            let cascade = self.parse_drop_action();
            return Ok(Statement::DropSchema {
                name,
                if_exists,
                cascade,
            });
        }
        if self.consume_kw("TABLE") {
            let if_exists = self.parse_if_exists()?;
            let (schema, name) = self.parse_qualified_name()?;
            let cascade = self.parse_drop_action();
            return Ok(Statement::DropTable {
                schema,
                name,
                if_exists,
                cascade,
            });
        }
        if self.consume_kw("INDEX") {
            self.reject_concurrently()?;
            let if_exists = self.parse_if_exists()?;
            let (schema, name) = self.parse_qualified_name()?;
            let _ = self.parse_drop_action();
            return Ok(Statement::DropIndex {
                schema,
                name,
                if_exists,
            });
        }
        if self.consume_kw("EXTENSION") {
            let if_exists = self.parse_if_exists()?;
            let name = self.expect_ident()?;
            let _ = self.parse_drop_action();
            return Ok(Statement::DropExtension { name, if_exists });
        }
        if self.consume_kw("ROLE") || self.consume_kw("USER") {
            let if_exists = self.parse_if_exists()?;
            let name = self.expect_ident()?;
            return Ok(Statement::DropRole { name, if_exists });
        }
        Err(RdbError::syntax("unsupported DROP target"))
    }

    fn parse_drop_action(&mut self) -> bool {
        let cascade = self.consume_kw("CASCADE");
        if !cascade {
            let _ = self.consume_kw("RESTRICT");
        }
        cascade
    }

    pub(super) fn parse_truncate(&mut self) -> RdbResult<Statement> {
        let _ = self.consume_kw("TABLE");
        let _ = self.consume_kw("ONLY");
        let (schema, name) = self.parse_qualified_name()?;
        let mut restart_identity = false;
        let mut cascade = false;
        let mut seen_identity = false;
        let mut seen_behavior = false;
        loop {
            if !seen_identity && self.consume_kw("RESTART") {
                self.expect_kw("IDENTITY")?;
                restart_identity = true;
                seen_identity = true;
            } else if !seen_identity && self.consume_kw("CONTINUE") {
                self.expect_kw("IDENTITY")?;
                restart_identity = false;
                seen_identity = true;
            } else if !seen_behavior && self.consume_kw("CASCADE") {
                cascade = true;
                seen_behavior = true;
            } else if !seen_behavior && self.consume_kw("RESTRICT") {
                cascade = false;
                seen_behavior = true;
            } else {
                break;
            }
        }
        Ok(Statement::TruncateTable {
            schema,
            name,
            restart_identity,
            cascade,
        })
    }

    pub(super) fn parse_grant_or_revoke(&mut self, is_grant: bool) -> RdbResult<Statement> {
        let role = self.expect_ident()?;
        self.expect_kw(if is_grant { "TO" } else { "FROM" })?;
        let member = self.expect_ident()?;
        Ok(if is_grant {
            Statement::GrantRole { role, member }
        } else {
            Statement::RevokeRole { role, member }
        })
    }

    fn parse_create_database(&mut self) -> RdbResult<Statement> {
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.expect_ident()?;
        let has_with = self.consume_kw("WITH");
        let mut parsed_any = false;
        let mut template = None;
        let mut unsupported = None;
        loop {
            if self.consume_kw("TEMPLATE") {
                if template.is_some() {
                    return Err(RdbError::syntax("duplicate TEMPLATE option"));
                }
                let _ = self.consume_if(&Token::Eq);
                template = Some(self.expect_ident()?);
            } else if self.consume_kw("OWNER") {
                let _ = self.consume_if(&Token::Eq);
                let _ = self.expect_ident()?;
                unsupported.get_or_insert("OWNER");
            } else if self.consume_kw("ENCODING") {
                let _ = self.consume_if(&Token::Eq);
                let tok = self.advance();
                if matches!(
                    tok,
                    Token::StringLit(_) | Token::Ident(_) | Token::QuotedIdent(_)
                ) {
                    unsupported.get_or_insert("ENCODING");
                } else {
                    return Err(RdbError::syntax(format!(
                        "expected encoding name after ENCODING, found {tok:?}"
                    )));
                }
            } else {
                break;
            }
            parsed_any = true;
        }
        if has_with && !parsed_any {
            return Err(RdbError::syntax(
                "expected option after WITH in CREATE DATABASE",
            ));
        }
        if let Some(opt) = unsupported {
            if !matches!(self.peek(), Token::Semicolon | Token::Eof) {
                return Err(RdbError::syntax(format!(
                    "unexpected trailing token {:?}",
                    self.peek()
                )));
            }
            return Err(RdbError::feature_not_supported(format!(
                "CREATE DATABASE {opt} option is not supported"
            )));
        }
        Ok(Statement::CreateDatabase {
            name,
            if_not_exists,
            template,
        })
    }

    fn reject_concurrently(&mut self) -> RdbResult<()> {
        if self.consume_kw("CONCURRENTLY") {
            return Err(RdbError::feature_not_supported(
                "INDEX CONCURRENTLY is not supported",
            ));
        }
        Ok(())
    }

    fn parse_role_options(&mut self) -> RdbResult<RoleOptions> {
        let name = self.expect_ident()?;
        let _ = self.consume_kw("WITH");
        let mut can_login = None;
        let mut is_superuser = None;
        let mut password = None;
        loop {
            if self.consume_kw("LOGIN") {
                can_login = Some(true);
            } else if self.consume_kw("NOLOGIN") {
                can_login = Some(false);
            } else if self.consume_kw("SUPERUSER") {
                is_superuser = Some(true);
            } else if self.consume_kw("NOSUPERUSER") {
                is_superuser = Some(false);
            } else if self.consume_kw("PASSWORD") {
                let Token::StringLit(pw) = self.advance() else {
                    return Err(RdbError::syntax("expected string literal after PASSWORD"));
                };
                password = Some(pw);
            } else {
                break;
            }
        }
        Ok(RoleOptions {
            name,
            can_login,
            is_superuser,
            password,
        })
    }

    pub(super) fn parse_if_not_exists(&mut self) -> RdbResult<bool> {
        if self.consume_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) fn parse_if_exists(&mut self) -> RdbResult<bool> {
        if self.consume_kw("IF") {
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) fn parse_ident_list_parens(&mut self) -> RdbResult<Vec<String>> {
        self.expect(&Token::LParen)?;
        if self.consume_if(&Token::RParen) {
            return Ok(Vec::new());
        }
        self.parse_ident_list_until_rparen()
    }

    pub(super) fn parse_nonempty_ident_list_parens(&mut self) -> RdbResult<Vec<String>> {
        self.expect(&Token::LParen)?;
        self.parse_ident_list_until_rparen()
    }

    fn parse_ident_list_until_rparen(&mut self) -> RdbResult<Vec<String>> {
        let mut cols = Vec::new();
        loop {
            cols.push(self.expect_ident()?);
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        self.expect(&Token::RParen)?;
        Ok(cols)
    }

    /// Format a consumed token span back into space-separated SQL.
    fn span_sql(&self, start: usize, end: usize) -> String {
        self.tokens[start..end]
            .iter()
            .map(Token::to_sql)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Capture non-empty raw SQL tokens inside `(...)`.
    fn capture_paren_sql(&mut self, expected: &str) -> RdbResult<String> {
        self.expect(&Token::LParen)?;
        let start = self.pos;
        let mut depth = 1usize;
        while depth > 0 {
            match self.advance() {
                Token::LParen => depth += 1,
                Token::RParen => depth -= 1,
                Token::Eof => return Err(RdbError::syntax("unterminated '(' in DDL")),
                _ => {}
            }
        }
        if start == self.pos - 1 {
            return Err(RdbError::syntax(format!("expected {expected}")));
        }
        Ok(self.span_sql(start, self.pos - 1))
    }
}

#[cfg(test)]
mod tests;
