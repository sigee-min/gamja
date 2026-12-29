//! Pure-Rust SQL lexer, AST, and recursive-descent parser (zero external parser crates).

pub mod ast;
pub(crate) mod parser;
pub(crate) mod token;

pub use ast::Statement;
pub(crate) use parser::parse_sql_in_schema;
pub use parser::{parse_expr_str, parse_sql};
