//! Recursive-descent parser for SQL `CREATE INDEX` DDL grammar.

use super::super::Parser;
use crate::{
    catalog::{IndexMethod, VectorOpClass},
    sql::{ast::Statement, token::Token},
};
use contracts::rdb::{RdbError, RdbResult};

const VECTOR_OP_CLASSES: [(&str, VectorOpClass); 3] = [
    ("vector_l2_ops", VectorOpClass::L2),
    ("vector_cosine_ops", VectorOpClass::Cosine),
    ("vector_ip_ops", VectorOpClass::InnerProduct),
];

impl Parser<'_> {
    pub(super) fn parse_create_index(&mut self, unique: bool) -> RdbResult<Statement> {
        self.reject_concurrently()?;
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.expect_ident()?;
        self.expect_kw("ON")?;
        let (schema, table) = self.parse_qualified_name()?;
        let method = if self.consume_kw("USING") {
            match self.expect_ident()?.as_str() {
                "btree" => IndexMethod::BTree,
                "hnsw" => IndexMethod::Hnsw,
                "spfresh" => IndexMethod::Spfresh,
                other => {
                    return Err(RdbError::feature_not_supported(format!(
                        "unsupported index method '{other}'"
                    )));
                }
            }
        } else {
            IndexMethod::BTree
        };
        self.expect(&Token::LParen)?;
        let mut columns = Vec::new();
        let mut vector_op_class = None;
        loop {
            columns.push(self.expect_ident()?);
            if let Some(s) = self.peek().as_ident()
                && let Some((_, op)) = VECTOR_OP_CLASSES
                    .into_iter()
                    .find(|(op_name, _)| s.eq_ignore_ascii_case(op_name))
            {
                self.advance();
                vector_op_class = Some(op);
            }
            if self.consume_kw("DESC") {
                return Err(RdbError::feature_not_supported(
                    "INDEX DESC ordering is not supported",
                ));
            }
            let _ = self.consume_kw("ASC");
            if !self.consume_if(&Token::Comma) {
                break;
            }
        }
        self.expect(&Token::RParen)?;
        if self.consume_kw("WITH") {
            let opts = self.capture_paren_sql("option inside WITH (...)")?;
            return Err(RdbError::feature_not_supported(format!(
                "INDEX WITH options ({opts}) are not supported"
            )));
        }
        let vector_op_class = match (method, vector_op_class) {
            (IndexMethod::BTree, Some(_)) => {
                return Err(RdbError::feature_not_supported(
                    "vector operator class is not supported for btree indexes",
                ));
            }
            (IndexMethod::BTree, None) => None,
            (IndexMethod::Hnsw | IndexMethod::Spfresh, op) => Some(op.unwrap_or(VectorOpClass::L2)),
        };
        Ok(Statement::CreateIndex {
            name,
            if_not_exists,
            unique,
            schema,
            table,
            method,
            columns,
            vector_op_class,
        })
    }
}
