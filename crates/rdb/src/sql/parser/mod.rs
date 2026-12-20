//! Pure-Rust recursive-descent SQL parser entry point and token cursor helpers.

mod ddl;
mod dml;
mod expr;

use super::{
    ast::Statement,
    token::{Token, tokenize},
};
use contracts::rdb::{
    RdbColumnType, RdbError, RdbIsolationLevel, RdbResult,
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
    set_values: Option<Vec<String>>,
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

    pub(super) fn parse_qualified_name(&mut self) -> RdbResult<(Option<String>, String)> {
        let first = self.expect_ident()?;
        if self.consume_if(&Token::Dot) {
            let second = self.expect_ident()?;
            Ok((Some(first), second))
        } else {
            Ok((None, first))
        }
    }

    pub(super) fn parse_column_type(&mut self) -> RdbResult<RdbColumnType> {
        let name = self.expect_ident()?;
        let mut base = match name.as_str() {
            "bool" | "boolean" => RdbColumnType::Bool,
            "int2" | "smallint" | "smallserial" => RdbColumnType::Int2,
            "int" | "int4" | "integer" | "serial" => RdbColumnType::Int4,
            "int8" | "bigint" | "bigserial" => RdbColumnType::Int8,
            "float4" | "real" => RdbColumnType::Float4,
            "float8" | "float" => RdbColumnType::Float8,
            "double" => {
                if !self.consume_kw("PRECISION") {
                    return Err(RdbError::undefined_object("type \"double\" does not exist"));
                }
                RdbColumnType::Float8
            }
            "numeric" | "decimal" => {
                self.parse_optional_type_modifiers("numeric precision", 1, 1_000, true)?;
                RdbColumnType::Numeric
            }
            "text" | "citext" | "name" => RdbColumnType::Text,
            "varchar" | "char" | "character" => {
                if name == "character" {
                    let _ = self.consume_kw("VARYING");
                }
                self.parse_optional_type_modifiers("character length", 1, 10_485_760, false)?;
                RdbColumnType::Text
            }
            "bytea" => RdbColumnType::Bytea,
            "json" | "jsonb" => RdbColumnType::Jsonb,
            "uuid" => RdbColumnType::Uuid,
            "timestamp" | "timestamptz" => {
                self.parse_optional_type_modifiers("timestamp precision", 0, 6, false)?;
                let with_tz = name == "timestamptz" || self.consume_kw("WITH");
                if (name == "timestamp" && with_tz) || (!with_tz && self.consume_kw("WITHOUT")) {
                    self.expect_kw("TIME")?;
                    self.expect_kw("ZONE")?;
                }
                if with_tz {
                    RdbColumnType::Timestamptz
                } else {
                    RdbColumnType::Timestamp
                }
            }
            "vector" => {
                let dim = if self.consume_if(&Token::LParen) {
                    let d = match self.advance() {
                        Token::IntLit(n) if n > 0 && n <= 16_384 => n as u32,
                        other => {
                            return Err(RdbError::syntax(format!(
                                "invalid vector dimension {other:?}"
                            )));
                        }
                    };
                    self.expect(&Token::RParen)?;
                    Some(d)
                } else {
                    None
                };
                RdbColumnType::Vector(dim)
            }
            other => {
                return Err(RdbError::syntax(format!("unsupported SQL type '{other}'")));
            }
        };

        if self.consume_if(&Token::LBracket) {
            self.expect(&Token::RBracket)?;
            base = RdbColumnType::Array(Box::new(base));
        }
        Ok(base)
    }

    fn parse_optional_type_modifiers(
        &mut self,
        label: &str,
        min: i64,
        max: i64,
        allow_scale: bool,
    ) -> RdbResult<()> {
        if !self.consume_if(&Token::LParen) {
            return Ok(());
        }
        let first = self.expect_type_modifier_int(label, min, max)?;
        if allow_scale && self.consume_if(&Token::Comma) {
            self.expect_type_modifier_int("numeric scale", 0, first)?;
        }
        self.expect(&Token::RParen)
    }

    fn expect_type_modifier_int(&mut self, label: &str, min: i64, max: i64) -> RdbResult<i64> {
        match self.advance() {
            Token::IntLit(n) if (min..=max).contains(&n) => Ok(n),
            other => Err(RdbError::syntax(format!(
                "invalid {label} modifier {other:?}; expected integer in {min}..={max}"
            ))),
        }
    }

    pub(super) fn parse_statement(&mut self) -> RdbResult<Statement> {
        if self.consume_kw("BEGIN") {
            let _ = self.consume_kw("TRANSACTION") || self.consume_kw("WORK");
            return self.parse_begin_options();
        }
        if self.consume_kw("START") {
            self.expect_kw("TRANSACTION")?;
            return self.parse_begin_options();
        }
        if self.consume_kw("COMMIT") || self.consume_kw("END") {
            let _ = self.consume_kw("TRANSACTION") || self.consume_kw("WORK");
            return Ok(Statement::Commit);
        }
        if self.consume_kw("ROLLBACK") || self.consume_kw("ABORT") {
            let _ = self.consume_kw("TRANSACTION") || self.consume_kw("WORK");
            if self.consume_kw("TO") {
                let _ = self.consume_kw("SAVEPOINT");
                return Ok(Statement::RollbackToSavepoint(self.expect_ident()?));
            }
            return Ok(Statement::Rollback);
        }
        if self.consume_kw("SAVEPOINT") {
            return Ok(Statement::Savepoint(self.expect_ident()?));
        }
        if self.consume_kw("RELEASE") {
            let _ = self.consume_kw("SAVEPOINT");
            return Ok(Statement::ReleaseSavepoint(self.expect_ident()?));
        }
        if self.consume_kw("CREATE") {
            return self.parse_create();
        }
        if self.consume_kw("ALTER") {
            return self.parse_alter();
        }
        if self.consume_kw("DROP") {
            return self.parse_drop();
        }
        if self.consume_kw("TRUNCATE") {
            return self.parse_truncate();
        }
        if self.consume_kw("GRANT") {
            return self.parse_grant_or_revoke(true);
        }
        if self.consume_kw("REVOKE") {
            return self.parse_grant_or_revoke(false);
        }
        if self.consume_kw("INSERT") {
            return Ok(Statement::Insert(self.parse_insert()?));
        }
        if self.consume_kw("UPDATE") {
            return Ok(Statement::Update(self.parse_update()?));
        }
        if self.consume_kw("DELETE") {
            return Ok(Statement::Delete(self.parse_delete()?));
        }
        if self.peek().is_kw("SELECT") || self.peek().is_kw("WITH") {
            return Ok(Statement::Select(Box::new(self.parse_select()?)));
        }
        if self.consume_kw("EXPLAIN") {
            if self.consume_kw("ANALYZE") {
                return Err(RdbError::feature_not_supported(
                    "EXPLAIN ANALYZE is not supported",
                ));
            }
            return Ok(Statement::Explain(Box::new(self.parse_statement()?)));
        }
        if self.consume_kw("SET") {
            return self.parse_set();
        }
        if self.consume_kw("SHOW") {
            let name = if self.consume_kw("TRANSACTION") {
                if self.consume_kw("ISOLATION") {
                    self.expect_kw("LEVEL")?;
                    "transaction_isolation".into()
                } else {
                    "transaction".into()
                }
            } else {
                self.expect_ident()?
            };
            return Ok(Statement::Show(name));
        }
        Err(RdbError::syntax(format!(
            "unexpected statement token {:?}",
            self.peek()
        )))
    }

    fn parse_begin_options(&mut self) -> RdbResult<Statement> {
        let mut isolation = None;
        let mut read_only = false;
        let mut seen_mode = false;
        loop {
            let had_comma = seen_mode && self.consume_if(&Token::Comma);
            if self.consume_kw("ISOLATION") {
                self.expect_kw("LEVEL")?;
                if self.consume_kw("READ") {
                    if self.consume_kw("COMMITTED") || self.consume_kw("UNCOMMITTED") {
                        isolation = Some(RdbIsolationLevel::ReadCommitted);
                    } else {
                        return Err(RdbError::syntax("expected COMMITTED after READ"));
                    }
                } else if self.consume_kw("REPEATABLE") {
                    self.expect_kw("READ")?;
                    isolation = Some(RdbIsolationLevel::RepeatableRead);
                } else if self.consume_kw("SERIALIZABLE") {
                    isolation = Some(RdbIsolationLevel::Serializable);
                } else {
                    return Err(RdbError::syntax("unsupported isolation level"));
                }
                seen_mode = true;
            } else if self.consume_kw("READ") {
                if self.consume_kw("ONLY") {
                    read_only = true;
                } else if self.consume_kw("WRITE") {
                    read_only = false;
                } else {
                    return Err(RdbError::syntax("expected ONLY or WRITE after READ"));
                }
                seen_mode = true;
            } else if had_comma {
                return Err(RdbError::syntax(format!(
                    "expected transaction mode after ',', found {:?}",
                    self.peek()
                )));
            } else {
                break;
            }
        }
        Ok(Statement::Begin {
            isolation,
            read_only,
        })
    }

    fn parse_set(&mut self) -> RdbResult<Statement> {
        let start = self.pos;
        if self.consume_kw("TRANSACTION") && self.consume_kw("READ") {
            if self.consume_kw("ONLY") {
                return Ok(Statement::SetTransactionReadOnly(true));
            }
            if self.consume_kw("WRITE") {
                return Ok(Statement::SetTransactionReadOnly(false));
            }
            return Err(RdbError::syntax("expected ONLY or WRITE after READ"));
        }
        self.pos = start;
        let local = self.consume_kw("LOCAL");
        if !local {
            let _ = self.consume_kw("SESSION");
        }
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
}

#[cfg(test)]
mod tests {
    use super::super::ast::{Expr, SelectItem};
    use super::{Statement, parse_sql};
    use contracts::rdb::{RdbColumnType, RdbErrorCode};

    #[test]
    fn rejects_explain_analyze_and_keeps_plain_explain() {
        for sql in [
            "EXPLAIN ANALYZE SELECT 1",
            "Explain AnAlYzE SELECT id FROM t",
            "explain analyze update t set v = 2 where id = 1",
            "eXpLaIn aNaLyZe UPDATE t SET v = 2 WHERE id = 1",
        ] {
            let err = parse_sql(sql).expect_err(sql);
            assert_eq!(
                (err.code, err.sqlstate()),
                (RdbErrorCode::FeatureNotSupported, "0A000"),
                "{sql}"
            );
        }
        assert!(matches!(
            parse_sql("EXPLAIN SELECT 1").unwrap(),
            Statement::Explain(s) if matches!(*s, Statement::Select(_))
        ));
        assert!(matches!(
            parse_sql("EXPLAIN UPDATE t SET v = 2 WHERE id = 1").unwrap(),
            Statement::Explain(s) if matches!(*s, Statement::Update(_))
        ));
    }

    #[test]
    fn rejects_duplicate_limit_and_offset_clauses() {
        for sql in [
            "SELECT 1 LIMIT 0 LIMIT 1",
            "SELECT 1 OFFSET 1 OFFSET 0",
            "SELECT 1 LIMIT 1 OFFSET 2 limit 3",
            "SELECT 1 OFFSET 1 LIMIT 1 OFFSET 0",
            "SELECT 1 LIMIT $1 LIMIT $2",
            "SELECT 1 OFFSET $1 OFFSET $2",
            "SELECT 1 LIMIT $1 OFFSET $2 LIMIT $3",
            "SELECT 1 OFFSET $1 LIMIT $2 OFFSET $3",
            "WITH c AS (SELECT 1 LIMIT 1 LIMIT 2) SELECT * FROM c",
        ] {
            assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
        }
        for sql in [
            "SELECT 1 LIMIT 1",
            "SELECT 1 OFFSET 2",
            "SELECT 1 LIMIT 1 OFFSET 2",
            "SELECT 1 OFFSET $1 LIMIT $2",
            "WITH c AS (SELECT 1 LIMIT 1 OFFSET 2) SELECT * FROM c LIMIT 3 OFFSET 4",
        ] {
            assert!(matches!(parse_sql(sql), Ok(Statement::Select(_))), "{sql}");
        }
        for sql in [
            "START",
            "START WORK",
            "BEGIN , READ ONLY",
            "BEGIN READ WRITE,",
            "SET statement_timeout 0",
            "SET foo = 1 + 2",
            "SET foo =",
            "SET foo = 1,",
            "SET foo = , 1",
            "SET foo = -",
            "SET foo = 1 2",
            "SHOW TRANSACTION ISOLATION",
            "SHOW TRANSACTION ISOLATION;",
            "show transaction isolation",
            "SHOW TRANSACTION ISOLATION foo",
            "SHOW TRANSACTION ISOLATION LEVEL extra",
        ] {
            assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
        }
        for sql in [
            "START TRANSACTION",
            "BEGIN WORK READ ONLY",
            "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY",
            "BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE",
            "SET TRANSACTION READ ONLY",
            "SET TRANSACTION READ WRITE",
        ] {
            assert!(parse_sql(sql).is_ok(), "{sql}");
        }
        for (sql, val, loc) in [
            ("SET LOCAL statement_timeout = 0", "0", true),
            ("SET statement_timeout TO '2s'", "2s", false),
            ("SET foo = +1, -2.5", "+1, -2.5", false),
        ] {
            assert!(
                matches!(parse_sql(sql), Ok(Statement::Set { value, local, .. }) if value == val && local == loc),
                "{sql}"
            );
        }
        for (sql, expected) in [
            ("SHOW transaction_isolation", "transaction_isolation"),
            ("SHOW TRANSACTION ISOLATION LEVEL", "transaction_isolation"),
            ("ShOw TrAnSaCtIoN iSoLaTiOn LeVeL;", "transaction_isolation"),
            ("SHOW server_version", "server_version"),
            ("SHOW TRANSACTION", "transaction"),
        ] {
            assert!(
                matches!(parse_sql(sql), Ok(Statement::Show(ref name)) if name == expected),
                "{sql}"
            );
        }
        for sql in [
            "CREATE TABLE t (a VARCHAR(bogus))",
            "CREATE TABLE t (a VARCHAR((12)))",
            "CREATE TABLE t (a NUMERIC(1,,2))",
            "CREATE TABLE t (a NUMERIC(0))",
            "CREATE TABLE t (a NUMERIC(10, 11))",
            "CREATE TABLE t (a TIMESTAMP())",
            "CREATE TABLE t (a TIMESTAMP(7))",
            "CREATE TABLE t (a TIMESTAMP WITH)",
            "CREATE TABLE t (a TIMESTAMP WITH ZONE)",
            "CREATE TABLE t (a TIMESTAMP WITHOUT TIME)",
            "CREATE TABLE t (a TEXT(12))",
            "SELECT CAST('x' AS VARCHAR(bogus))",
            "SELECT CAST(1 AS NUMERIC(1,,2))",
            "SELECT CAST('x' AS TIMESTAMP WITHOUT)",
            "SELECT 'x'::VARCHAR(12, 2)",
            "SELECT 'x'::NUMERIC(10,)",
            "SELECT 'x'::TIMESTAMP WITH TIME",
            "SELECT 'x'::TIMESTAMP WITHOUT ZONE",
            "SELECT CAST(NULL AS TIMESTAMPTZ())",
            "SELECT 'x'::TIMESTAMPTZ(bogus)",
            "CREATE TABLE t (a TIMESTAMPTZ(3, 0))",
            "CREATE TABLE t (a TIMESTAMPTZ(-1))",
            "SELECT CAST(NULL AS TIMESTAMPTZ(7))",
            "SELECT CAST(NULL AS TIMESTAMPTZ(3) WITH TIME ZONE)",
            "CREATE TABLE t (a TIMESTAMPTZ WITH TIME ZONE)",
            "SELECT NULL::TIMESTAMPTZ WITHOUT TIME ZONE",
        ] {
            assert_eq!(parse_sql(sql).unwrap_err().sqlstate(), "42601", "{sql}");
        }
        assert!(matches!(
            parse_sql("CREATE TABLE t (a VARCHAR(12), b NUMERIC(10,2), c TIMESTAMP(3) WITH TIME ZONE, d TIMESTAMP WITHOUT TIME ZONE, e VARCHAR(12)[], f VECTOR(3))"),
            Ok(Statement::CreateTable { columns, .. })
                if columns.iter().map(|c| &c.col_type).eq([
                    &RdbColumnType::Text, &RdbColumnType::Numeric, &RdbColumnType::Timestamptz,
                    &RdbColumnType::Timestamp, &RdbColumnType::Array(Box::new(RdbColumnType::Text)),
                    &RdbColumnType::Vector(Some(3)),
                ])
        ));
        let (tz, f8) = (RdbColumnType::Timestamptz, RdbColumnType::Float8);
        let tza = RdbColumnType::Array(Box::new(tz.clone()));
        let f8a = RdbColumnType::Array(Box::new(f8.clone()));
        let mut type_cases = vec![
            ("DOUBLE PRECISION".into(), &f8),
            ("DoUbLe PrEcIsIoN".into(), &f8),
            ("FLOAT8".into(), &f8),
            ("FLOAT".into(), &f8),
            ("REAL".into(), &RdbColumnType::Float4),
            ("DOUBLE PRECISION[]".into(), &f8a),
            ("DoUbLe PrEcIsIoN[]".into(), &f8a),
        ];
        for p in ["", "(0)", "(3)", "(6)"] {
            type_cases.extend([
                (format!("TIMESTAMPTZ{p}"), &tz),
                (format!("TIMESTAMPTZ{p}[]"), &tza),
                (format!("TIMESTAMP{p} WITH TIME ZONE"), &tz),
                (format!("TIMESTAMP{p} WITH TIME ZONE[]"), &tza),
            ]);
        }
        for (ty, exp) in type_cases {
            for sql in [
                format!("CREATE TABLE t (a {ty})"),
                format!("SELECT CAST(NULL AS {ty})"),
                format!("SELECT NULL::{ty}"),
            ] {
                let got = match parse_sql(&sql).unwrap() {
                    Statement::CreateTable { columns, .. } => columns[0].col_type.clone(),
                    Statement::Select(s) => match &s.projection[0] {
                        SelectItem::Expr {
                            expr: Expr::Cast { target, .. },
                            ..
                        } => target.clone(),
                        other => panic!("{sql}: {other:?}"),
                    },
                    other => panic!("{sql}: {other:?}"),
                };
                assert_eq!(&got, exp, "{sql}");
            }
        }
        for ty in ["DOUBLE", "double", "DOUBLE[]", "DoUbLe"] {
            for sql in [
                format!("CREATE TABLE t (v {ty})"),
                format!("SELECT CAST(1 AS {ty})"),
                format!("SELECT 1::{ty}"),
            ] {
                let err = parse_sql(&sql).expect_err(&sql);
                assert_eq!(
                    (err.code, err.sqlstate()),
                    (RdbErrorCode::UndefinedObject, "42704"),
                    "{sql}"
                );
            }
        }
    }
}
