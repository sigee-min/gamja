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
mod tests {
    use super::super::parse_sql;
    use crate::catalog::{IndexMethod, VectorOpClass};
    use crate::sql::ast::Statement;
    use contracts::rdb::RdbErrorCode;

    #[test]
    fn rejects_concurrently_on_index_ddl() {
        for sql in [
            "CREATE INDEX CONCURRENTLY ix ON t (k)",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix ON t (k)",
            "CREATE UNIQUE INDEX CONCURRENTLY ix ON t (k)",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix ON t (k)",
            "CREATE INDEX concurrently ix ON t (k)",
            "DROP INDEX CONCURRENTLY ix",
            "DROP INDEX CONCURRENTLY IF EXISTS ix",
            "DROP INDEX concurrently ix",
        ] {
            let err = parse_sql(sql).expect_err(sql);
            assert_eq!(
                (err.code, err.sqlstate()),
                (RdbErrorCode::FeatureNotSupported, "0A000"),
                "{sql}"
            );
        }
        assert!(matches!(
            parse_sql("CREATE INDEX ix ON t (k)").unwrap(),
            Statement::CreateIndex { .. }
        ));
        assert!(matches!(
            parse_sql("DROP INDEX ix").unwrap(),
            Statement::DropIndex { .. }
        ));
    }

    #[test]
    fn validates_create_index_direction_and_with_options() {
        let u = (RdbErrorCode::FeatureNotSupported, "0A000");
        let s = (RdbErrorCode::SyntaxError, "42601");
        for (sql, want) in [
            ("CREATE INDEX ix ON t (k DESC)", u),
            (
                "CREATE INDEX ix ON t USING hnsw (emb vector_l2_ops desc)",
                u,
            ),
            ("CREATE INDEX ix ON t (k) WITH (fillfactor = 70)", u),
            ("CREATE INDEX ix ON t (k) WITH", s),
            ("CREATE INDEX ix ON t (k) WITH (fillfactor = 70", s),
            ("CREATE INDEX ix ON t (k) WITH ()", s),
            ("CREATE INDEX ix ON t (k vector_cosine_ops)", u),
            ("CREATE INDEX ix ON t USING BTREE (k vector_l2_ops)", u),
            ("CREATE INDEX ix ON t (k, b vector_ip_ops)", u),
            ("CREATE UNIQUE INDEX ix ON t (k vector_cosine_ops)", u),
            ("CREATE INDEX IF NOT EXISTS ix ON t (k vector_l2_ops)", u),
            (
                "CREATE UNIQUE INDEX IF NOT EXISTS ix ON t USING btree (k, b VECTOR_COSINE_OPS)",
                u,
            ),
            ("CREATE INDEX ix ON t (k vector_cosine_ops", s),
            ("CREATE INDEX ix ON t (k vector_cosine_ops) WITH", s),
            ("CREATE INDEX ix ON t (k unknown_ops)", s),
            ("CREATE EXTENSION vector WITH SCHEMA missing", u),
            (
                "CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA missing",
                u,
            ),
            ("CREATE EXTENSION vector WITH SCHEMA \"PUBLIC\"", u),
            ("CREATE EXTENSION missing_ext WITH SCHEMA missing", u),
            ("CREATE EXTENSION vector WITH", s),
            ("CREATE EXTENSION vector WITH SCHEMA", s),
            ("CREATE EXTENSION vector WITH VERSION '0.7.4'", s),
            ("CREATE DATABASE demo WITH OWNER alice", u),
            ("CREATE DATABASE demo OWNER = \"Alice\"", u),
            ("CREATE DATABASE demo WITH ENCODING 'not_an_encoding'", u),
            ("CREATE DATABASE demo WITH TEMPLATE prod OWNER alice", u),
            ("CREATE DATABASE demo WITH", s),
            ("CREATE DATABASE demo WITH OWNER", s),
            ("CREATE DATABASE demo WITH OWNER =", s),
            ("CREATE DATABASE demo WITH ENCODING", s),
            ("CREATE DATABASE demo WITH ENCODING =", s),
            ("CREATE DATABASE demo WITH TEMPLATE", s),
            ("CREATE DATABASE demo WITH TEMPLATE =", s),
            ("CREATE DATABASE demo TEMPLATE t1 TEMPLATE t2", s),
            ("CREATE DATABASE demo WITH OWNER ENCODING 'UTF8'", s),
            ("DROP SCHEMA demo CASCADE RESTRICT", s),
            ("DROP SCHEMA demo RESTRICT CASCADE", s),
            ("DROP SCHEMA demo CASCADE CASCADE", s),
            ("DROP SCHEMA demo RESTRICT RESTRICT", s),
            ("DROP SCHEMA IF EXISTS demo CASCADE RESTRICT", s),
            ("DROP SCHEMA demo cascade restrict", s),
            ("DROP TABLE demo CASCADE RESTRICT", s),
            ("DROP TABLE demo RESTRICT CASCADE", s),
            ("DROP TABLE demo CASCADE CASCADE", s),
            ("DROP TABLE demo RESTRICT RESTRICT", s),
            ("DROP TABLE IF EXISTS demo CASCADE RESTRICT", s),
            ("CREATE ROLE r PASSWORD 123", s),
            ("ALTER USER r WITH PASSWORD", s),
            ("CREATE ROLE r WITH WITH LOGIN", s),
            ("ALTER ROLE r PASSWORD 'a' extra", s),
            ("CREATE ROLE", s),
            ("ALTER USER", s),
        ] {
            let err = parse_sql(sql).expect_err(sql);
            assert_eq!((err.code, err.sqlstate()), want, "{sql}");
        }
        for (clause, want) in [
            ("ALWAYS AS IDENTITY", u),
            ("AS IDENTITY", s),
            ("BY AS IDENTITY", s),
            ("ALWAYS DEFAULT AS IDENTITY", s),
            ("BY ALWAYS AS IDENTITY", s),
            ("DEFAULT AS IDENTITY", s),
            ("ALWAYS", s),
        ] {
            for ddl in [
                format!("CREATE TABLE t (id INT GENERATED {clause})"),
                format!("ALTER TABLE t ADD COLUMN id INT GENERATED {clause}"),
            ] {
                let err = parse_sql(&ddl).expect_err(&ddl);
                assert_eq!((err.code, err.sqlstate()), want, "{ddl}");
            }
        }
        use crate::sql::ast::AlterTableAction::AddColumn;
        let m = (RdbErrorCode::DatatypeMismatch, "42804");
        const GEN_ID: &str = "GENERATED BY DEFAULT AS IDENTITY";
        for (spec, flags, def) in [
            (format!("INT {GEN_ID}"), (false, true), None),
            (format!("INT2 {GEN_ID}"), (false, true), None),
            (format!("INT4 {GEN_ID}"), (false, true), None),
            (format!("INT8 {GEN_ID}"), (false, true), None),
            (format!("SMALLINT {GEN_ID}"), (false, true), None),
            (format!("INTEGER {GEN_ID}"), (false, true), None),
            (format!("BIGINT {GEN_ID}"), (false, true), None),
            ("SERIAL".into(), (true, false), None),
            ("BIGSERIAL".into(), (true, false), None),
            ("SMALLSERIAL".into(), (true, false), None),
            ("INT DEFAULT 42".into(), (false, false), Some("42")),
        ] {
            for ddl in [
                format!("CREATE TABLE t (id {spec})"),
                format!("ALTER TABLE t ADD COLUMN id {spec}"),
            ] {
                let c = match parse_sql(&ddl).expect(&ddl) {
                    Statement::CreateTable { mut columns, .. } => columns.pop().unwrap(),
                    Statement::AlterTable {
                        action: AddColumn { column, .. },
                        ..
                    } => column,
                    other => panic!("{ddl}: {other:?}"),
                };
                let got = ((c.is_serial, c.is_identity), c.default_sql.as_deref());
                assert_eq!(got, (flags, def), "{ddl}");
                assert_eq!(c.nullable, !(flags.0 || flags.1), "{ddl}");
            }
        }
        for (spec, want) in [
            (format!("INT {GEN_ID} DEFAULT 42"), s),
            (format!("INT DEFAULT 42 {GEN_ID}"), s),
            (format!("INT {GEN_ID} NOT NULL DEFAULT 42"), s),
            (format!("INT {GEN_ID} {GEN_ID}"), s),
            (format!("TEXT {GEN_ID} DEFAULT 42"), s),
            (format!("TEXT {GEN_ID}"), m),
            (format!("NUMERIC {GEN_ID}"), m),
            (format!("INT[] {GEN_ID}"), m),
            ("SERIAL DEFAULT 42".into(), s),
            ("BIGSERIAL DEFAULT 42".into(), s),
            ("SMALLSERIAL DEFAULT 42".into(), s),
            (format!("SERIAL {GEN_ID}"), s),
            (format!("BIGSERIAL {GEN_ID}"), s),
            (format!("SMALLSERIAL {GEN_ID}"), s),
            ("SERIAL GENERATED ALWAYS AS IDENTITY".into(), u),
        ] {
            for ddl in [
                format!("CREATE TABLE t (id {spec}, v INT)"),
                format!("ALTER TABLE t ADD COLUMN id {spec}"),
            ] {
                let e = parse_sql(&ddl).expect_err(&ddl);
                assert_eq!((e.code, e.sqlstate()), want, "{ddl}");
            }
        }
        for (sql, want_ifne) in [
            ("CREATE EXTENSION vector", false),
            (
                "CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public",
                true,
            ),
            ("CREATE EXTENSION vector WITH SCHEMA PUBLIC", false),
        ] {
            let stmt = parse_sql(sql).expect(sql);
            assert!(
                matches!(&stmt, Statement::CreateExtension { name, if_not_exists } if name == "vector" && *if_not_exists == want_ifne),
                "{sql}: {stmt:?}"
            );
        }
        use IndexMethod::{BTree, Hnsw, Spfresh};
        use VectorOpClass::{Cosine, InnerProduct as Ip, L2};
        for (tail, method, col, op) in [
            ("(k ASC)", BTree, "k", None),
            ("USING btree (k)", BTree, "k", None),
            ("(vector_cosine_ops)", BTree, "vector_cosine_ops", None),
            ("USING hnsw (emb)", Hnsw, "emb", Some(L2)),
            ("USING hnsw (emb vector_l2_ops)", Hnsw, "emb", Some(L2)),
            ("USING hnsw (emb vector_ip_ops)", Hnsw, "emb", Some(Ip)),
            ("USING spfresh (emb)", Spfresh, "emb", Some(L2)),
            (
                "USING spfresh (emb vector_cosine_ops)",
                Spfresh,
                "emb",
                Some(Cosine),
            ),
        ] {
            let sql = format!("CREATE INDEX ix ON t {tail}");
            let stmt = parse_sql(&sql).expect(&sql);
            assert!(
                matches!(
                    &stmt,
                    Statement::CreateIndex {
                        name, if_not_exists: false, unique: false, schema: None,
                        table, method: m, columns, vector_op_class,
                    } if name == "ix" && table == "t" && *m == method
                        && *columns == [col] && *vector_op_class == op
                ),
                "{sql}: {stmt:?}"
            );
        }
        for (sql, n, ifne, t) in [
            ("CREATE DATABASE d", "d", false, None),
            (r#"CREATE DATABASE IF NOT EXISTS "D""#, "D", true, None),
            (r#"CREATE DATABASE "D" TEMPLATE "P""#, "D", false, Some("P")),
            ("CREATE DATABASE d WITH TEMPLATE = p", "d", false, Some("p")),
        ] {
            let stmt = parse_sql(sql).expect(sql);
            assert!(
                matches!(
                    &stmt,
                    Statement::CreateDatabase { name, if_not_exists, template }
                        if name == n && *if_not_exists == ifne && template.as_deref() == t
                ),
                "{sql}: {stmt:?}"
            );
        }
        for (sql, want_ie, want_c) in [
            ("DROP SCHEMA demo", false, false),
            ("DROP SCHEMA demo RESTRICT", false, false),
            ("DROP SCHEMA demo CASCADE", false, true),
            ("DROP SCHEMA IF EXISTS demo CASCADE", true, true),
            ("DROP TABLE demo", false, false),
            ("DROP TABLE demo RESTRICT", false, false),
            ("DROP TABLE demo CASCADE", false, true),
        ] {
            let stmt = parse_sql(sql).expect(sql);
            assert!(
                matches!(
                    &stmt,
                    Statement::DropSchema { name, if_exists, cascade }
                        | Statement::DropTable { name, if_exists, cascade, .. }
                        if name == "demo" && *if_exists == want_ie && *cascade == want_c
                ),
                "{sql}: {stmt:?}"
            );
        }
        let s = (RdbErrorCode::SyntaxError, "42601");
        for sql in [
            "CREATE TABLE t (a INT DEFAULT (1 + 2",
            "CREATE TABLE t (a INT CHECK (a > 0",
            "CREATE TABLE t (a INT CHECK ())",
            "CREATE TABLE t (a INT, CONSTRAINT c CHECK ( ))",
            "CREATE TABLE t (a INT DEFAULT CHECK (a > 0))",
            "CREATE TABLE t (a INT DEFAULT NOT NULL)",
            "CREATE TABLE t (a INT DEFAULT NOT)",
            "CREATE TABLE t (a INT DEFAULT CASE WHEN TRUE THEN NULL ELSE 7)",
            "ALTER TABLE t ADD COLUMN a INT DEFAULT NOT",
            "ALTER TABLE t ADD COLUMN a INT DEFAULT 1 DEFAULT 2",
            "CREATE TABLE t (a INT DEFAULT 1 NOT NULL DEFAULT 2)",
            "CREATE TABLE t (id INT,)",
            "CREATE TABLE t (id INT, PRIMARY KEY (id),)",
            "CREATE TABLE t (id INT, PRIMARY KEY ())",
            "CREATE TABLE t (id INT, PRIMARY KEY (/* empty */))",
            "CREATE TABLE t (id INT, CONSTRAINT c UNIQUE ())",
            "CREATE TABLE t (id INT, FOREIGN KEY () REFERENCES p (id))",
            "CREATE TABLE t (id INT, FOREIGN KEY (id) REFERENCES p (/* empty */))",
            "CREATE TABLE t (id INT REFERENCES p ())",
            "ALTER TABLE t ADD CONSTRAINT c PRIMARY KEY ()",
            "ALTER TABLE t ADD CONSTRAINT c UNIQUE (/* empty */)",
            "ALTER TABLE t ADD CONSTRAINT c FOREIGN KEY () REFERENCES p (id)",
            "ALTER TABLE t ADD COLUMN pid INT REFERENCES p (/* empty */)",
        ] {
            let err = parse_sql(sql).expect_err(sql);
            assert_eq!((err.code, err.sqlstate()), s, "{sql}");
        }
        for (spec, want_sql, want_nullable) in [
            (
                "INT DEFAULT CASE WHEN TRUE THEN NULL ELSE 7 END",
                "CASE WHEN TRUE THEN NULL ELSE 7 END",
                true,
            ),
            (
                "TEXT DEFAULT CASE WHEN TRUE THEN 'NOT NULL' ELSE NULL END NULL",
                "CASE WHEN TRUE THEN 'NOT NULL' ELSE NULL END",
                true,
            ),
            ("BOOL DEFAULT NOT FALSE NOT NULL", "NOT FALSE", false),
            (
                "BOOL DEFAULT TRUE IS NOT NULL NOT NULL",
                "TRUE IS NOT NULL",
                false,
            ),
            (
                "BOOL DEFAULT NULL IS NOT NULL NULL",
                "NULL IS NOT NULL",
                true,
            ),
            ("INT DEFAULT NULL NOT NULL", "NULL", false),
        ] {
            for ddl in [
                format!("CREATE TABLE t (a {spec})"),
                format!("ALTER TABLE t ADD COLUMN a {spec}"),
            ] {
                let col = match parse_sql(&ddl).expect(&ddl) {
                    Statement::CreateTable { columns, .. } => columns.into_iter().next().unwrap(),
                    Statement::AlterTable {
                        action: AddColumn { column, .. },
                        ..
                    } => column,
                    other => panic!("{ddl}: {other:?}"),
                };
                assert_eq!(col.default_sql.as_deref(), Some(want_sql), "{ddl}");
                assert_eq!(col.nullable, want_nullable, "{ddl}");
                super::super::parse_expr_str(want_sql).expect(want_sql);
            }
        }
        let stmt = super::super::parse_sql_in_schema(
            "CREATE TABLE t (a INT DEFAULT NULL NOT NULL REFERENCES p, b TEXT DEFAULT coalesce(f('a, b)', 1), (2)) CHECK (b != 'x)y'), CONSTRAINT c CHECK ((a > 0) AND (b != 'x)y')), FOREIGN KEY (b, a) REFERENCES s.q (y, x))",
            "app",
        )
        .unwrap();
        let Statement::CreateTable {
            columns,
            constraints,
            ..
        } = stmt
        else {
            panic!("{stmt:?}");
        };
        assert_eq!(columns[0].default_sql.as_deref(), Some("NULL"));
        assert!(!columns[0].nullable);
        assert_eq!(
            columns[1].default_sql.as_deref(),
            Some("coalesce ( f ( 'a, b)' , 1 ) , ( 2 ) )")
        );
        assert_eq!(
            format!("{constraints:?}"),
            r#"[ForeignKey { name: "a_fkey", columns: ["a"], ref_schema: "app", ref_table: "p", ref_columns: [] }, Check { name: "b_check", expr_sql: "b != 'x)y'" }, Check { name: "c", expr_sql: "( a > 0 ) AND ( b != 'x)y' )" }, ForeignKey { name: "", columns: ["b", "a"], ref_schema: "s", ref_table: "q", ref_columns: ["y", "x"] }]"#
        );
        let (t, f, n) = (Some(true), Some(false), None);
        for (sql, l, su, pw) in [
            ("CREATE ROLE r", f, f, None),
            ("CREATE USER r", t, f, None),
            ("CREATE role r WITH", f, f, None),
            ("CREATE USER r WITH SUPERUSER NOLOGIN", f, t, None),
            ("CREATE ROLE r PASSWORD 'a' PASSWORD 'b'", f, f, Some("b")),
            ("CREATE ROLE r LOGIN NOLOGIN SUPERUSER", f, t, None),
            ("ALTER ROLE r", n, n, None),
            ("ALTER USER r", n, n, None),
            ("ALTER ROLE r WITH", n, n, None),
            ("ALTER ROLE r WITH NOLOGIN", f, n, None),
            (
                "ALTER USER r WITH PASSWORD 'a' PASSWORD 'b'",
                n,
                n,
                Some("b"),
            ),
            ("ALTER ROLE r SUPERUSER NOSUPERUSER LOGIN", t, f, None),
        ] {
            let stmt = parse_sql(sql).unwrap();
            assert!(
                matches!(&stmt, Statement::CreateRole { name, can_login, is_superuser, password } if sql.starts_with("CREATE") && name == "r" && (Some(*can_login), Some(*is_superuser), password.as_deref()) == (l, su, pw))
                    || matches!(&stmt, Statement::AlterRole { name, can_login, is_superuser, password } if sql.starts_with("ALTER") && name == "r" && (*can_login, *is_superuser, password.as_deref()) == (l, su, pw)),
                "{sql}: {stmt:?}"
            );
        }
        assert!(
            matches!(parse_sql("CREATE ROLE r PASSWORD 123"), Err(e) if e.message == "expected string literal after PASSWORD")
        );
        assert!(
            matches!(parse_sql("ALTER USER r WITH PASSWORD"), Err(e) if e.message == "expected string literal after PASSWORD")
        );
        assert!(matches!(
            parse_sql(r#"CREATE TABLE t ("a,b" INT)"#).unwrap(),
            Statement::CreateTable { columns, .. } if columns[0].name == "a,b"
        ));
        assert!(matches!(
            parse_sql("CREATE TABLE t ()").unwrap(),
            Statement::CreateTable { columns, constraints, .. } if columns.is_empty() && constraints.is_empty()
        ));
        assert!(matches!(
            parse_sql("CREATE TABLE t (a INT, b INT, CONSTRAINT c PRIMARY KEY (b, a), CONSTRAINT u UNIQUE (a, b))").unwrap(),
            Statement::CreateTable { constraints, .. }
                if format!("{constraints:?}") == r#"[PrimaryKey { name: "c", columns: ["b", "a"] }, Unique { name: "u", columns: ["a", "b"] }]"#
        ));
    }

    #[tokio::test]
    async fn dangling_comma_create_leaves_no_relation() {
        use contracts::rdb::{RdbPort, RdbSessionContext, RdbValue::Int4};
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let grp = volume::device::Group::create_image(dir.path().join("t.img"), 32 << 20).unwrap();
        let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
        let slab = Arc::new(contracts_test_support::MemSlab::default());
        let tbl = Arc::new(table::engine::TableEngine::new(store.clone(), slab.clone()));
        let pf = contracts::table::PlatformTableClient::new(tbl.clone(), tbl);
        let rtr = Arc::new(crate::SingleStoreRouter::new(store));
        let eng = crate::RdbEngine::open(rtr, slab, pf, None, crate::RdbConfig::default());
        let s = RdbSessionContext::default();
        let q = |sql| eng.execute_statement_capped(&s, sql, &[], None);
        for bad in [
            "CREATE TABLE t (id INT,)",
            "CREATE TABLE t (id INT, PRIMARY KEY (id),)",
            "CREATE TABLE bad (id INT GENERATED BY DEFAULT AS IDENTITY DEFAULT 42, v INT)",
            "CREATE TABLE bad (id SERIAL DEFAULT 42, v INT)",
            "CREATE TABLE bad (id INT GENERATED BY DEFAULT AS IDENTITY GENERATED BY DEFAULT AS IDENTITY)",
            "CREATE TABLE bad (id BIGSERIAL GENERATED BY DEFAULT AS IDENTITY)",
        ] {
            let e = q(bad).await.unwrap_err();
            assert_eq!((e.code, e.sqlstate()), (RdbErrorCode::SyntaxError, "42601"));
        }
        let e = q("CREATE TABLE bad (id TEXT GENERATED BY DEFAULT AS IDENTITY)")
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.sqlstate()),
            (RdbErrorCode::DatatypeMismatch, "42804")
        );
        assert_eq!(
            q("SELECT * FROM bad").await.unwrap_err().sqlstate(),
            "42P01"
        );
        q("CREATE TABLE t (id INT PRIMARY KEY)").await.unwrap();
        for bad in [
            "ALTER TABLE t ADD COLUMN bad INT DEFAULT 42 GENERATED BY DEFAULT AS IDENTITY",
            "ALTER TABLE t ADD COLUMN bad SMALLSERIAL DEFAULT 42",
        ] {
            let e = q(bad).await.unwrap_err();
            assert_eq!((e.code, e.sqlstate()), (RdbErrorCode::SyntaxError, "42601"));
        }
        let e = q("ALTER TABLE t ADD COLUMN bad TEXT GENERATED BY DEFAULT AS IDENTITY")
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.sqlstate()),
            (RdbErrorCode::DatatypeMismatch, "42804")
        );
        assert_eq!(
            q("SELECT bad FROM t").await.unwrap_err().sqlstate(),
            "42703"
        );
        for sql in [
            "ALTER TABLE t ADD COLUMN d INT DEFAULT 42",
            "INSERT INTO t (id) VALUES (1)",
            "CREATE TABLE g (id INT GENERATED BY DEFAULT AS IDENTITY, v INT DEFAULT 7)",
            "INSERT INTO g (id) VALUES (99)",
            "INSERT INTO g (v) VALUES (10)",
            "CREATE TABLE sr (id SERIAL, v INT)",
            "INSERT INTO sr (v) VALUES (5)",
        ] {
            q(sql).await.unwrap();
        }
        let g = q("SELECT id, v FROM g ORDER BY id").await.unwrap().rows;
        assert_eq!(
            (
                q("SELECT id, d FROM t").await.unwrap().rows[0]
                    .values
                    .as_slice(),
                g[0].values.as_slice(),
                g[1].values.as_slice(),
                q("SELECT id, v FROM sr").await.unwrap().rows[0]
                    .values
                    .as_slice(),
            ),
            (
                [Int4(1), Int4(42)].as_slice(),
                [Int4(1), Int4(10)].as_slice(),
                [Int4(99), Int4(7)].as_slice(),
                [Int4(1), Int4(5)].as_slice(),
            )
        );
        let syn = (RdbErrorCode::SyntaxError, "42601");
        q("CREATE TABLE p (id INT PRIMARY KEY)").await.unwrap();
        q("INSERT INTO p VALUES (1)").await.unwrap();
        for bad in [
            "CREATE TABLE bad_k (id INT, PRIMARY KEY ())",
            "CREATE TABLE bad_k (id INT, UNIQUE ())",
            "CREATE TABLE bad_k (id INT, FOREIGN KEY () REFERENCES p (id))",
            "CREATE TABLE bad_k (id INT REFERENCES p (/* empty */))",
        ] {
            let e = q(bad).await.unwrap_err();
            assert_eq!((e.code, e.sqlstate()), syn, "{bad}");
        }
        let ok = "CREATE TABLE bad_k (id INT PRIMARY KEY, v INT UNIQUE, pid INT REFERENCES p)";
        q(ok).await.unwrap();
        q("INSERT INTO bad_k VALUES (10, 20, 1)").await.unwrap();
        let cons = q("SELECT * FROM pg_catalog.pg_constraint")
            .await
            .unwrap()
            .rows;
        let idxs = q("SELECT * FROM pg_catalog.pg_index").await.unwrap().rows;
        for bad in [
            "ALTER TABLE bad_k ADD CONSTRAINT c PRIMARY KEY ()",
            "ALTER TABLE bad_k ADD CONSTRAINT c UNIQUE (/* empty */)",
            "ALTER TABLE bad_k ADD CONSTRAINT c FOREIGN KEY () REFERENCES p (id)",
            "ALTER TABLE bad_k ADD COLUMN x INT REFERENCES p (/* empty */)",
        ] {
            let e = q(bad).await.unwrap_err();
            assert_eq!((e.code, e.sqlstate()), syn, "{bad}");
        }
        for (sql, want) in [
            ("SELECT * FROM pg_catalog.pg_constraint", cons),
            ("SELECT * FROM pg_catalog.pg_index", idxs),
        ] {
            assert_eq!(q(sql).await.unwrap().rows, want, "{sql}");
        }
        let row = q("SELECT id, v, pid FROM bad_k").await.unwrap().rows;
        assert_eq!(row[0].values.as_slice(), [Int4(10), Int4(20), Int4(1)]);
        for (sql, state) in [
            ("INSERT INTO bad_k VALUES (11, 21, 99)", "23503"),
            ("INSERT INTO bad_k VALUES (10, 22, 1)", "23505"),
            ("INSERT INTO bad_k VALUES (12, 20, 1)", "23505"),
        ] {
            assert_eq!(q(sql).await.unwrap_err().sqlstate(), state, "{sql}");
        }
    }
}
