//! Immutable expression policy for DDL defaults and column CHECK constraints.

use crate::sql::ast::Expr;
use contracts::rdb::{RdbError, RdbResult};

/// Validate that `expr` is a pure immutable expression (no parameters, aggregates,
/// volatile/session functions, or side effects). When `allow_col` is `Some(name)`,
/// unqualified references to that single column are permitted (for `ADD COLUMN CHECK`).
pub(crate) fn validate_immutable_expr(expr: &Expr, allow_col: Option<&str>) -> RdbResult<()> {
    let label = if allow_col.is_some() {
        "CHECK"
    } else {
        "DEFAULT"
    };
    let reject = |msg: String| {
        Err(RdbError::feature_not_supported(format!(
            "ALTER TABLE ADD COLUMN {label} {msg}"
        )))
    };
    match expr {
        Expr::Param(_) => reject("cannot contain parameters".into()),
        Expr::Column { table, name } => {
            if table.is_none() && allow_col == Some(name.as_str()) {
                Ok(())
            } else {
                reject(format!("cannot reference column \"{name}\""))
            }
        }
        Expr::Aggregate(_) => reject("cannot contain aggregate functions".into()),
        Expr::Function { schema, name, .. }
            if schema.as_deref().is_some_and(|s| s != "pg_catalog")
                || !matches!(
                    name.as_str(),
                    "coalesce"
                        | "nullif"
                        | "lower"
                        | "upper"
                        | "length"
                        | "char_length"
                        | "character_length"
                        | "octet_length"
                        | "trim"
                        | "btrim"
                        | "abs"
                ) =>
        {
            reject(format!(
                "uses non-immutable or unsupported function \"{name}\""
            ))
        }
        _ => expr.try_for_each_child(|child| validate_immutable_expr(child, allow_col)),
    }
}
