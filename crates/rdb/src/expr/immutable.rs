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
        Expr::Literal(_) => Ok(()),
        Expr::Param(_) => reject("cannot contain parameters".into()),
        Expr::Column { table, name } => {
            if table.is_none() && allow_col.is_some_and(|c| c.eq_ignore_ascii_case(name)) {
                Ok(())
            } else {
                reject(format!("cannot reference column \"{name}\""))
            }
        }
        Expr::Aggregate(_) => reject("cannot contain aggregate functions".into()),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            validate_immutable_expr(expr, allow_col)
        }
        Expr::Binary { left, right, .. } => [left.as_ref(), right.as_ref()]
            .into_iter()
            .try_for_each(|e| validate_immutable_expr(e, allow_col)),
        Expr::InList { expr, list, .. } => std::iter::once(expr.as_ref())
            .chain(list)
            .try_for_each(|e| validate_immutable_expr(e, allow_col)),
        Expr::Between {
            expr, low, high, ..
        } => [expr.as_ref(), low.as_ref(), high.as_ref()]
            .into_iter()
            .try_for_each(|e| validate_immutable_expr(e, allow_col)),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => operand
            .as_deref()
            .into_iter()
            .chain(when_then.iter().flat_map(|(w, t)| [w, t]))
            .chain(else_expr.as_deref())
            .try_for_each(|e| validate_immutable_expr(e, allow_col)),
        Expr::Array(args) | Expr::Row(args) => args
            .iter()
            .try_for_each(|e| validate_immutable_expr(e, allow_col)),
        Expr::Function {
            schema, name, args, ..
        } => {
            let allowed = schema.is_none()
                && matches!(
                    name.to_ascii_lowercase().as_str(),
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
                );
            if !allowed {
                return reject(format!(
                    "uses non-immutable or unsupported function \"{name}\""
                ));
            }
            args.iter()
                .try_for_each(|e| validate_immutable_expr(e, allow_col))
        }
    }
}
