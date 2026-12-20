//! Recursive-descent parser for SQL table, column, and constraint DDL grammar.

use super::super::Parser;
use crate::{
    catalog::{ColumnDef, TableConstraint},
    sql::{ast::Statement, token::Token},
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult};

impl Parser<'_> {
    pub(super) fn parse_create_table(&mut self) -> RdbResult<Statement> {
        let if_not_exists = self.parse_if_not_exists()?;
        let (schema, name) = self.parse_qualified_name()?;
        self.expect(&Token::LParen)?;
        let mut columns = Vec::new();
        let mut constraints = Vec::new();
        if self.peek() != &Token::RParen {
            loop {
                if ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]
                    .into_iter()
                    .any(|kw| self.peek().is_kw(kw))
                {
                    let has_name = self.consume_kw("CONSTRAINT");
                    constraints.push(self.parse_table_constraint(has_name)?);
                } else {
                    let (col, extra_constraints) = self.parse_column_def()?;
                    columns.push(col);
                    constraints.extend(extra_constraints);
                }
                if !self.consume_if(&Token::Comma) {
                    break;
                }
            }
        }
        self.expect(&Token::RParen)?;
        Ok(Statement::CreateTable {
            schema,
            name,
            if_not_exists,
            columns,
            constraints,
        })
    }

    pub(super) fn parse_column_def(&mut self) -> RdbResult<(ColumnDef, Vec<TableConstraint>)> {
        let name = self.expect_ident()?;
        let is_serial = ["SERIAL", "BIGSERIAL", "SMALLSERIAL"]
            .into_iter()
            .any(|kw| self.peek().is_kw(kw));
        let col_type = self.parse_column_type()?;
        let mut nullability = None;
        let mut default_sql = None;
        let mut is_identity = false;
        let mut is_primary_key = false;
        let mut is_unique = false;
        let mut extra = Vec::new();

        loop {
            if self.peek().is_kw("NOT") || self.peek().is_kw("NULL") {
                let next = !self.consume_kw("NOT");
                if next {
                    self.advance();
                } else {
                    self.expect_kw("NULL")?;
                }
                if nullability.is_some_and(|prev| prev != next) {
                    return Err(RdbError::syntax(format!(
                        "conflicting NULL/NOT NULL declarations for column \"{name}\""
                    )));
                }
                nullability = Some(next);
            } else if self.consume_kw("PRIMARY") {
                self.expect_kw("KEY")?;
                if is_primary_key {
                    return Err(RdbError::new(
                        RdbErrorCode::InvalidTableDefinition,
                        format!("multiple primary keys for column \"{name}\" are not allowed"),
                    ));
                }
                is_primary_key = true;
            } else if self.consume_kw("UNIQUE") {
                is_unique = true;
            } else if self.consume_kw("DEFAULT") {
                if default_sql.is_some() {
                    return Err(RdbError::syntax(format!(
                        "multiple default values specified for column \"{name}\""
                    )));
                }
                default_sql = Some(self.capture_default_sql()?);
            } else if self.consume_kw("GENERATED") {
                let always = if self.consume_kw("ALWAYS") {
                    true
                } else if self.consume_kw("BY") {
                    self.expect_kw("DEFAULT")?;
                    false
                } else {
                    return Err(RdbError::syntax(
                        "expected ALWAYS or BY DEFAULT after GENERATED",
                    ));
                };
                self.expect_kw("AS")?;
                self.expect_kw("IDENTITY")?;
                if always {
                    return Err(RdbError::feature_not_supported(
                        "GENERATED ALWAYS AS IDENTITY is not supported",
                    ));
                }
                is_identity = true;
            } else if self.consume_kw("CHECK") {
                extra.push(self.parse_check_constraint(format!("{name}_check"))?);
            } else if self.consume_kw("REFERENCES") {
                extra.push(
                    self.parse_foreign_key_constraint(format!("{name}_fkey"), vec![name.clone()])?,
                );
            } else {
                break;
            }
        }

        Ok((
            ColumnDef {
                name,
                col_type,
                nullable: !(is_serial || is_identity || is_primary_key)
                    && nullability.unwrap_or(true),
                default_sql,
                is_serial,
                is_identity,
                is_primary_key,
                is_unique,
            },
            extra,
        ))
    }

    pub(super) fn parse_table_constraint(&mut self, has_name: bool) -> RdbResult<TableConstraint> {
        let name = if has_name {
            self.expect_ident()?
        } else {
            String::new()
        };
        if self.consume_kw("PRIMARY") {
            self.expect_kw("KEY")?;
            let columns = self.parse_ident_list_parens()?;
            Ok(TableConstraint::PrimaryKey { name, columns })
        } else if self.consume_kw("UNIQUE") {
            let columns = self.parse_ident_list_parens()?;
            Ok(TableConstraint::Unique { name, columns })
        } else if self.consume_kw("CHECK") {
            self.parse_check_constraint(name)
        } else if self.consume_kw("FOREIGN") {
            self.expect_kw("KEY")?;
            let columns = self.parse_ident_list_parens()?;
            self.expect_kw("REFERENCES")?;
            self.parse_foreign_key_constraint(name, columns)
        } else {
            Err(RdbError::syntax("unsupported table constraint"))
        }
    }

    fn parse_check_constraint(&mut self, name: String) -> RdbResult<TableConstraint> {
        let expr_sql = self.capture_paren_sql("expression inside CHECK (...)")?;
        Ok(TableConstraint::Check { name, expr_sql })
    }

    fn parse_foreign_key_constraint(
        &mut self,
        name: String,
        columns: Vec<String>,
    ) -> RdbResult<TableConstraint> {
        let (ref_schema, ref_table) = self.parse_qualified_name()?;
        let ref_columns = if self.peek() == &Token::LParen {
            self.parse_ident_list_parens()?
        } else {
            Vec::new()
        };
        Ok(TableConstraint::ForeignKey {
            name,
            columns,
            ref_schema: ref_schema.unwrap_or_else(|| self.default_schema.to_owned()),
            ref_table,
            ref_columns,
        })
    }

    /// Parse a column `DEFAULT` expression using the expression grammar and retain its SQL span.
    fn capture_default_sql(&mut self) -> RdbResult<String> {
        let tok = self.peek();
        if (tok.is_kw("NOT") && self.peek_at(1).is_kw("NULL"))
            || [
                "PRIMARY",
                "UNIQUE",
                "DEFAULT",
                "CHECK",
                "REFERENCES",
                "GENERATED",
            ]
            .into_iter()
            .any(|kw| tok.is_kw(kw))
        {
            return Err(RdbError::syntax("expected expression after DEFAULT"));
        }
        let start = self.pos;
        let _ = self.parse_expr()?;
        Ok(self.span_sql(start, self.pos))
    }
}
