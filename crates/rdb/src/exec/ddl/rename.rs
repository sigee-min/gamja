//! Structured CHECK expression rewriting for `ALTER TABLE ... RENAME TO`.

use crate::{
    catalog::{TableConstraint, TableMeta},
    exec::{dml::bind_check_constraint, table_eval_columns},
    expr::resolve_column_index,
    sql::ast::{AggCall, BinaryOp, Expr, UnaryOp},
};
use contracts::rdb::{RdbError, RdbResult, RdbValue};

/// Rewrite table-qualified column references inside `CHECK` constraints bound to `original` so
/// they refer to `proposed.name`, then rebind every check against `proposed` before publication.
/// Unqualified checks, literals, and non-matching expressions keep their original SQL verbatim.
pub(super) fn rewrite_check_constraints(
    original: &TableMeta,
    proposed: &mut TableMeta,
) -> RdbResult<()> {
    let orig_cols = table_eval_columns(original, Some(&original.name));
    let new_cols = table_eval_columns(proposed, Some(&proposed.name));
    for con in &mut proposed.constraints {
        let TableConstraint::Check { name, expr_sql } = con else {
            continue;
        };
        let mut expr = bind_check_constraint(&orig_cols, name, expr_sql)?;
        if rewrite_table_qualifiers(&mut expr, &orig_cols, &proposed.name) {
            let rewritten = format_expr_sql(&expr)?;
            bind_check_constraint(&new_cols, name, &rewritten)?;
            *expr_sql = rewritten;
        } else {
            bind_check_constraint(&new_cols, name, expr_sql)?;
        }
    }
    Ok(())
}

fn rewrite_table_qualifiers(
    expr: &mut Expr,
    orig_cols: &[(Option<String>, String)],
    new_name: &str,
) -> bool {
    let mut changed = false;
    match expr {
        Expr::Literal(_) | Expr::Param(_) | Expr::Aggregate(AggCall::CountStar) => {}
        Expr::Column { table, name } => {
            if let Some(qualifier) = table
                && !qualifier.eq_ignore_ascii_case(new_name)
                && resolve_column_index(orig_cols, Some(qualifier), name).is_some()
            {
                *qualifier = new_name.to_owned();
                changed = true;
            }
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Aggregate(AggCall::Expr { expr, .. }) => {
            changed |= rewrite_table_qualifiers(expr, orig_cols, new_name);
        }
        Expr::Binary { left, right, .. } => {
            changed |= rewrite_table_qualifiers(left, orig_cols, new_name);
            changed |= rewrite_table_qualifiers(right, orig_cols, new_name);
        }
        Expr::InList { expr, list, .. } => {
            changed |= rewrite_table_qualifiers(expr, orig_cols, new_name);
            for item in list {
                changed |= rewrite_table_qualifiers(item, orig_cols, new_name);
            }
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            changed |= rewrite_table_qualifiers(expr, orig_cols, new_name);
            changed |= rewrite_table_qualifiers(low, orig_cols, new_name);
            changed |= rewrite_table_qualifiers(high, orig_cols, new_name);
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op) = operand {
                changed |= rewrite_table_qualifiers(op, orig_cols, new_name);
            }
            for (when_expr, then_expr) in when_then {
                changed |= rewrite_table_qualifiers(when_expr, orig_cols, new_name);
                changed |= rewrite_table_qualifiers(then_expr, orig_cols, new_name);
            }
            if let Some(el) = else_expr {
                changed |= rewrite_table_qualifiers(el, orig_cols, new_name);
            }
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => {
            for arg in args {
                changed |= rewrite_table_qualifiers(arg, orig_cols, new_name);
            }
        }
    }
    changed
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn format_expr_list(args: &[Expr]) -> RdbResult<String> {
    let mut parts = Vec::with_capacity(args.len());
    for arg in args {
        parts.push(format_expr_sql(arg)?);
    }
    Ok(parts.join(", "))
}

fn format_expr_sql(expr: &Expr) -> RdbResult<String> {
    match expr {
        Expr::Literal(val) => format_literal_sql(val),
        Expr::Param(idx) => Ok(format!("${idx}")),
        Expr::Column { table, name } => Ok(match table {
            Some(t) => format!("{}.{}", quote_ident(t), quote_ident(name)),
            None => quote_ident(name),
        }),
        Expr::Unary { op, expr } => {
            let prefix = match op {
                UnaryOp::Not => "NOT ",
                UnaryOp::Neg => "-",
                UnaryOp::Pos => "+",
            };
            Ok(format!("({prefix}{})", format_expr_sql(expr)?))
        }
        Expr::Binary { left, op, right } => {
            let op_sql = match op {
                BinaryOp::Or => "OR",
                BinaryOp::And => "AND",
                BinaryOp::Eq => "=",
                BinaryOp::NotEq => "!=",
                BinaryOp::Lt => "<",
                BinaryOp::LtEq => "<=",
                BinaryOp::Gt => ">",
                BinaryOp::GtEq => ">=",
                BinaryOp::Add => "+",
                BinaryOp::Sub => "-",
                BinaryOp::Mul => "*",
                BinaryOp::Div => "/",
                BinaryOp::Mod => "%",
                BinaryOp::Concat => "||",
                BinaryOp::Like => "LIKE",
                BinaryOp::ILike => "ILIKE",
                BinaryOp::JsonArrow => "->",
                BinaryOp::JsonArrowText => "->>",
                BinaryOp::VecL2 => "<->",
                BinaryOp::VecCosine => "<=>",
                BinaryOp::VecInner => "<#>",
            };
            Ok(format!(
                "({} {op_sql} {})",
                format_expr_sql(left)?,
                format_expr_sql(right)?
            ))
        }
        Expr::IsNull { expr, negated } => Ok(format!(
            "({} IS {}NULL)",
            format_expr_sql(expr)?,
            if *negated { "NOT " } else { "" }
        )),
        Expr::InList {
            expr,
            list,
            negated,
        } => Ok(format!(
            "({} {}IN ({}))",
            format_expr_sql(expr)?,
            if *negated { "NOT " } else { "" },
            format_expr_list(list)?
        )),
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => Ok(format!(
            "({} {}BETWEEN {} AND {})",
            format_expr_sql(expr)?,
            if *negated { "NOT " } else { "" },
            format_expr_sql(low)?,
            format_expr_sql(high)?
        )),
        Expr::Cast { expr, target } => Ok(format!(
            "CAST({} AS {})",
            format_expr_sql(expr)?,
            target.pg_type_name()
        )),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            let mut out = String::from("(CASE");
            if let Some(op) = operand {
                out.push(' ');
                out.push_str(&format_expr_sql(op)?);
            }
            for (when_expr, then_expr) in when_then {
                out.push_str(" WHEN ");
                out.push_str(&format_expr_sql(when_expr)?);
                out.push_str(" THEN ");
                out.push_str(&format_expr_sql(then_expr)?);
            }
            if let Some(el) = else_expr {
                out.push_str(" ELSE ");
                out.push_str(&format_expr_sql(el)?);
            }
            out.push_str(" END)");
            Ok(out)
        }
        Expr::Function {
            schema,
            name,
            args,
            star,
            distinct,
        } => {
            let fn_name = match schema {
                Some(s) => format!("{}.{}", quote_ident(s), quote_ident(name)),
                None => quote_ident(name),
            };
            let inner = if *star {
                "*".to_owned()
            } else {
                let prefix = if *distinct { "DISTINCT " } else { "" };
                format!("{prefix}{}", format_expr_list(args)?)
            };
            Ok(format!("{fn_name}({inner})"))
        }
        Expr::Aggregate(_) => Err(RdbError::feature_not_supported(
            "aggregate expressions cannot appear in check constraints",
        )),
        Expr::Array(args) => Ok(format!("ARRAY[{}]", format_expr_list(args)?)),
        Expr::Row(args) => Ok(format!("ROW({})", format_expr_list(args)?)),
    }
}

fn format_literal_sql(val: &RdbValue) -> RdbResult<String> {
    match val {
        RdbValue::Null => Ok("NULL".to_owned()),
        RdbValue::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.to_owned()),
        RdbValue::Int8(v) if *v < 0 => Ok(format!("({v})")),
        RdbValue::Int8(v) => Ok(v.to_string()),
        RdbValue::Float8(v) if v.is_finite() => {
            let s = v.to_string();
            if s.contains(['.', 'e', 'E']) {
                Ok(s)
            } else {
                Ok(format!("{s}.0"))
            }
        }
        RdbValue::Text(s) => Ok(format!("'{}'", s.replace('\'', "''"))),
        other => Err(RdbError::feature_not_supported(format!(
            "unsupported literal {other:?} in check constraint rewrite"
        ))),
    }
}
