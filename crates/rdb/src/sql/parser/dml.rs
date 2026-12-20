//! Recursive-descent parser for SQL DML, queries, CTEs, JOINs, `AS OF SYSTEM TIME`, and `COPY`.

use super::Parser;
use crate::{
    mvcc::RowLockMode,
    sql::{
        ast::{
            CopyFormat, CteDef, DeleteStmt, InsertStmt, JoinClause, JoinKind, OnConflictAction,
            OnConflictClause, OrderByItem, SelectItem, SelectStmt, Statement, TableRef, UpdateStmt,
        },
        token::Token,
    },
};
use contracts::rdb::{RdbError, RdbResult};

impl Parser<'_> {
    pub(super) fn parse_insert(&mut self) -> RdbResult<InsertStmt> {
        self.expect_kw("INTO")?;
        let (schema, table) = self.parse_qualified_name()?;
        let columns = if self.peek() == &Token::LParen {
            Some(self.parse_ident_list_parens()?)
        } else {
            None
        };
        self.expect_kw("VALUES")?;
        let mut rows = Vec::new();
        loop {
            self.expect(&Token::LParen)?;
            let mut vals = Vec::new();
            if self.peek() != &Token::RParen {
                loop {
                    vals.push(self.parse_expr()?);
                    if !self.consume_if(&Token::Comma) {
                        break;
                    }
                }
            }
            self.expect(&Token::RParen)?;
            rows.push(vals);
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        let on_conflict = if self.consume_kw("ON") {
            self.expect_kw("CONFLICT")?;
            let target_columns = if self.peek() == &Token::LParen {
                let cols = self.parse_ident_list_parens()?;
                if cols.is_empty() {
                    return Err(RdbError::syntax(
                        "ON CONFLICT target column list cannot be empty",
                    ));
                }
                cols
            } else {
                Vec::new()
            };
            self.expect_kw("DO")?;
            let action = if self.consume_kw("NOTHING") {
                OnConflictAction::DoNothing
            } else if self.consume_kw("UPDATE") {
                if target_columns.is_empty() {
                    return Err(RdbError::syntax(
                        "ON CONFLICT DO UPDATE requires a conflict target",
                    ));
                }
                self.expect_kw("SET")?;
                let mut assignments = Vec::new();
                loop {
                    let col = self.expect_ident()?;
                    self.expect(&Token::Eq)?;
                    let val = self.parse_expr()?;
                    assignments.push((col, val));
                    if !self.consume_if(&Token::Comma) {
                        break;
                    }
                }
                OnConflictAction::DoUpdate(assignments)
            } else {
                return Err(RdbError::syntax("expected NOTHING or UPDATE after DO"));
            };
            Some(OnConflictClause {
                target_columns,
                action,
            })
        } else {
            None
        };
        let returning = if self.consume_kw("RETURNING") {
            self.parse_select_items()?
        } else {
            Vec::new()
        };
        Ok(InsertStmt {
            schema,
            table,
            columns,
            rows,
            on_conflict,
            returning,
        })
    }

    pub(super) fn parse_update(&mut self) -> RdbResult<UpdateStmt> {
        let (schema, table) = self.parse_qualified_name()?;
        let alias = self.parse_optional_table_alias(&["SET"])?;
        self.expect_kw("SET")?;
        let mut assignments = Vec::new();
        loop {
            let col = self.expect_ident()?;
            self.expect(&Token::Eq)?;
            let expr = self.parse_expr()?;
            assignments.push((col, expr));
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        let selection = if self.consume_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let returning = if self.consume_kw("RETURNING") {
            self.parse_select_items()?
        } else {
            Vec::new()
        };
        Ok(UpdateStmt {
            schema,
            table,
            alias,
            assignments,
            selection,
            returning,
        })
    }

    pub(super) fn parse_delete(&mut self) -> RdbResult<DeleteStmt> {
        self.expect_kw("FROM")?;
        let (schema, table) = self.parse_qualified_name()?;
        let alias = self.parse_optional_table_alias(&["WHERE", "RETURNING"])?;
        let selection = if self.consume_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let returning = if self.consume_kw("RETURNING") {
            self.parse_select_items()?
        } else {
            Vec::new()
        };
        Ok(DeleteStmt {
            schema,
            table,
            alias,
            selection,
            returning,
        })
    }

    pub(super) fn parse_select(&mut self) -> RdbResult<SelectStmt> {
        let mut ctes = Vec::new();
        if self.consume_kw("WITH") {
            loop {
                let name = self.expect_ident()?;
                self.expect_kw("AS")?;
                self.expect(&Token::LParen)?;
                let query = self.parse_select()?;
                self.expect(&Token::RParen)?;
                ctes.push(CteDef { name, query });
                if !self.consume_if(&Token::Comma) {
                    break;
                }
            }
        }
        self.expect_kw("SELECT")?;
        let distinct = self.consume_kw("DISTINCT");
        let projection = self.parse_select_items()?;

        let mut from = Vec::new();
        let mut joins = Vec::new();
        if self.consume_kw("FROM") {
            from.push(self.parse_table_ref()?);
            loop {
                if self.consume_if(&Token::Comma) {
                    let tbl = self.parse_table_ref()?;
                    joins.push(JoinClause {
                        kind: JoinKind::Cross,
                        table: tbl,
                        on: None,
                    });
                    continue;
                }
                let kind = if self.consume_kw("JOIN") {
                    Some(JoinKind::Inner)
                } else if self.consume_kw("INNER") {
                    self.expect_kw("JOIN")?;
                    Some(JoinKind::Inner)
                } else if self.consume_kw("LEFT") {
                    let _ = self.consume_kw("OUTER");
                    self.expect_kw("JOIN")?;
                    Some(JoinKind::Left)
                } else if self.consume_kw("RIGHT") {
                    let _ = self.consume_kw("OUTER");
                    self.expect_kw("JOIN")?;
                    Some(JoinKind::Right)
                } else if self.consume_kw("CROSS") {
                    self.expect_kw("JOIN")?;
                    Some(JoinKind::Cross)
                } else {
                    None
                };
                let Some(kind) = kind else { break };
                let table = self.parse_table_ref()?;
                let on = if self.consume_kw("ON") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                joins.push(JoinClause { kind, table, on });
            }
        }

        let selection = if self.consume_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.consume_kw("GROUP") {
            self.expect_kw("BY")?;
            loop {
                group_by.push(self.parse_expr()?);
                if !self.consume_if(&Token::Comma) {
                    break;
                }
            }
        }

        let having = if self.consume_kw("HAVING") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut order_by = Vec::new();
        if self.consume_kw("ORDER") {
            self.expect_kw("BY")?;
            loop {
                let expr = self.parse_expr()?;
                let desc = if self.consume_kw("DESC") {
                    true
                } else {
                    let _ = self.consume_kw("ASC");
                    false
                };
                let nulls_first = if self.consume_kw("NULLS") {
                    if self.consume_kw("FIRST") {
                        Some(true)
                    } else if self.consume_kw("LAST") {
                        Some(false)
                    } else {
                        return Err(RdbError::syntax("expected FIRST or LAST after NULLS"));
                    }
                } else {
                    None
                };
                order_by.push(OrderByItem {
                    expr,
                    desc,
                    nulls_first,
                });
                if !self.consume_if(&Token::Comma) {
                    break;
                }
            }
        }

        let mut limit = None;
        let mut offset = None;
        loop {
            if self.consume_kw("LIMIT") {
                if limit.is_some() {
                    return Err(RdbError::syntax("multiple LIMIT clauses not allowed"));
                }
                limit = Some(self.parse_expr()?);
            } else if self.consume_kw("OFFSET") {
                if offset.is_some() {
                    return Err(RdbError::syntax("multiple OFFSET clauses not allowed"));
                }
                offset = Some(self.parse_expr()?);
            } else {
                break;
            }
        }

        let lock_mode = if self.consume_kw("FOR") {
            if self.consume_kw("UPDATE") {
                Some(RowLockMode::Update)
            } else if self.consume_kw("SHARE") {
                Some(RowLockMode::Share)
            } else {
                return Err(RdbError::syntax("expected UPDATE or SHARE after FOR"));
            }
        } else {
            None
        };

        Ok(SelectStmt {
            ctes,
            distinct,
            projection,
            from,
            joins,
            selection,
            group_by,
            having,
            order_by,
            limit,
            offset,
            lock_mode,
        })
    }

    pub(super) fn parse_copy(&mut self) -> RdbResult<Statement> {
        let (schema, table) = self.parse_qualified_name()?;
        let columns = if self.peek() == &Token::LParen {
            let cols = self.parse_ident_list_parens()?;
            if cols.is_empty() {
                return Err(RdbError::syntax("COPY column list cannot be empty"));
            }
            Some(cols)
        } else {
            None
        };
        let from_stdin = if self.consume_kw("FROM") {
            self.expect_kw("STDIN")?;
            true
        } else if self.consume_kw("TO") {
            self.expect_kw("STDOUT")?;
            false
        } else {
            return Err(RdbError::syntax("COPY requires FROM STDIN or TO STDOUT"));
        };
        let mut format = None;
        let mut explicit_delimiter = None;
        let mut header = None;
        if self.consume_kw("WITH")
            || self.peek() == &Token::LParen
            || self.peek().is_kw("DELIMITER")
        {
            let in_parens = self.consume_if(&Token::LParen);
            loop {
                if self.consume_kw("FORMAT") {
                    if format.is_some() {
                        return Err(RdbError::syntax(
                            "conflicting or redundant COPY FORMAT option",
                        ));
                    }
                    let fmt = self.expect_ident()?;
                    format = Some(match fmt.as_str() {
                        "csv" => CopyFormat::Csv,
                        "text" => CopyFormat::Text,
                        other => {
                            return Err(RdbError::feature_not_supported(format!(
                                "unsupported COPY format '{other}'"
                            )));
                        }
                    });
                } else if self.consume_kw("CSV") {
                    if format.is_some() {
                        return Err(RdbError::syntax(
                            "conflicting or redundant COPY FORMAT option",
                        ));
                    }
                    format = Some(CopyFormat::Csv);
                } else if self.consume_kw("DELIMITER") {
                    if explicit_delimiter.is_some() {
                        return Err(RdbError::syntax(
                            "conflicting or redundant COPY DELIMITER option",
                        ));
                    }
                    let s = match self.advance() {
                        Token::StringLit(s) => s,
                        other => {
                            return Err(RdbError::syntax(format!(
                                "COPY delimiter must be a single-character string literal, found {other:?}"
                            )));
                        }
                    };
                    let mut chars = s.chars();
                    let (Some(ch), None) = (chars.next(), chars.next()) else {
                        return Err(RdbError::syntax(format!(
                            "COPY delimiter must be a single character, got {s:?}"
                        )));
                    };
                    explicit_delimiter = Some(ch);
                } else if self.consume_kw("HEADER") {
                    if header.is_some() {
                        return Err(RdbError::syntax(
                            "conflicting or redundant COPY HEADER option",
                        ));
                    }
                    header = Some(self.consume_kw("TRUE") || !self.consume_kw("FALSE"));
                } else if in_parens {
                    return Err(RdbError::syntax(format!(
                        "expected COPY option, found {:?}",
                        self.peek()
                    )));
                } else {
                    break;
                }
                if in_parens && !self.consume_if(&Token::Comma) {
                    break;
                }
            }
            if in_parens {
                self.expect(&Token::RParen)?;
            }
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
        Ok(Statement::Copy {
            schema,
            table,
            columns,
            from_stdin,
            format,
            delimiter,
            header,
        })
    }

    fn parse_select_items(&mut self) -> RdbResult<Vec<SelectItem>> {
        let mut items = Vec::new();
        loop {
            if self.consume_if(&Token::Star) {
                items.push(SelectItem::Wildcard);
            } else if matches!(self.peek(), Token::Ident(_) | Token::QuotedIdent(_))
                && self.peek_at(1) == &Token::Dot
                && self.peek_at(2) == &Token::Star
            {
                let qualifier = self.expect_ident()?;
                self.advance();
                self.advance();
                items.push(SelectItem::QualifiedWildcard(qualifier));
            } else {
                let expr = self.parse_expr()?;
                let alias = if self.consume_kw("AS") {
                    Some(self.expect_ident()?)
                } else if let Some(ident) = self.peek().as_ident()
                    && !is_clause_stopper(ident)
                {
                    Some(self.expect_ident()?)
                } else {
                    None
                };
                items.push(SelectItem::Expr { expr, alias });
            }
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        Ok(items)
    }

    fn parse_table_ref(&mut self) -> RdbResult<TableRef> {
        let (schema, name) = self.parse_qualified_name()?;
        let mut as_of_system_time = None;
        if self.peek().is_kw("AS") && self.peek_at(1).is_kw("OF") {
            self.advance();
            self.advance();
            self.expect_kw("SYSTEM")?;
            self.expect_kw("TIME")?;
            as_of_system_time = Some(self.parse_expr()?);
        }
        let alias = self.parse_optional_table_alias(&[
            "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "CROSS", "ON", "GROUP", "HAVING", "ORDER",
            "LIMIT", "OFFSET", "FOR", "SET",
        ])?;
        if as_of_system_time.is_none() && self.peek().is_kw("AS") && self.peek_at(1).is_kw("OF") {
            self.advance();
            self.advance();
            self.expect_kw("SYSTEM")?;
            self.expect_kw("TIME")?;
            as_of_system_time = Some(self.parse_expr()?);
        }
        Ok(TableRef {
            schema,
            name,
            alias,
            as_of_system_time,
        })
    }

    fn parse_optional_table_alias(&mut self, stoppers: &[&str]) -> RdbResult<Option<String>> {
        if self.peek().is_kw("AS") && !self.peek_at(1).is_kw("OF") {
            self.advance();
            return Ok(Some(self.expect_ident()?));
        }
        if let Some(ident) = self.peek().as_ident()
            && !is_clause_stopper(ident)
            && !stoppers.iter().any(|s| ident.eq_ignore_ascii_case(s))
        {
            return Ok(Some(self.expect_ident()?));
        }
        Ok(None)
    }
}

fn is_clause_stopper(ident: &str) -> bool {
    matches!(
        ident.to_ascii_uppercase().as_str(),
        "FROM"
            | "WHERE"
            | "GROUP"
            | "HAVING"
            | "ORDER"
            | "LIMIT"
            | "OFFSET"
            | "FOR"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "RIGHT"
            | "CROSS"
            | "ON"
            | "SET"
            | "VALUES"
            | "RETURNING"
            | "INTO"
            | "UNION"
            | "AS"
    )
}
