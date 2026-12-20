//! Static result-column expression type resolution shared by `PlainProjection` callers.

use crate::{
    expr::ColumnIndex,
    sql::ast::{AggCall, AggFunc, BinaryOp, Expr, UnaryOp},
};
use contracts::rdb::RdbColumnType;

fn is_int(ty: &RdbColumnType) -> bool {
    matches!(
        ty,
        RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8
    )
}

fn is_null_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::Literal(v) if v.is_null())
}

fn common_expr_type<'a>(
    exprs: impl IntoIterator<Item = &'a Expr>,
    input_types: &[RdbColumnType],
    lookup: &mut ColumnIndex<'_>,
    param_oids: &[u32],
) -> Option<RdbColumnType> {
    let mut ty: Option<RdbColumnType> = None;
    for expr in exprs.into_iter().filter(|e| !is_null_literal(e)) {
        let next = resolve_expr_type(expr, input_types, lookup, param_oids)?;
        if ty.as_ref().is_some_and(|prev| prev != &next) {
            return None;
        }
        ty.get_or_insert(next);
    }
    ty
}

/// Resolve an expression's output column type from bound inputs, parameter OIDs, and
/// operator/function/aggregate rules without evaluating expressions or scanning rows.
/// Returns `None` when the type cannot be determined statically.
pub(super) fn resolve_expr_type(
    expr: &Expr,
    input_types: &[RdbColumnType],
    lookup: &mut ColumnIndex<'_>,
    param_oids: &[u32],
) -> Option<RdbColumnType> {
    use BinaryOp as B;
    use RdbColumnType as T;
    let rec = |e, l: &mut ColumnIndex<'_>| resolve_expr_type(e, input_types, l, param_oids);
    match expr {
        Expr::Literal(v) => (!v.is_null()).then(|| v.inferred_type()),
        Expr::Param(idx) => param_oids
            .get(idx.saturating_sub(1))
            .copied()
            .and_then(pg_oid_to_column_type),
        Expr::Column { table, name } => lookup
            .resolve(table.as_deref(), name)
            .and_then(|i| input_types.get(i).cloned()),
        Expr::Cast { target, .. } => Some(target.clone()),
        Expr::IsNull { .. } | Expr::InList { .. } | Expr::Between { .. } => Some(T::Bool),
        Expr::Unary {
            op: UnaryOp::Not, ..
        } => Some(T::Bool),
        Expr::Unary { expr, .. } => rec(expr, lookup),
        Expr::Binary { left, op, right } => match op {
            B::Or
            | B::And
            | B::Eq
            | B::NotEq
            | B::Lt
            | B::LtEq
            | B::Gt
            | B::GtEq
            | B::Like
            | B::ILike => Some(T::Bool),
            B::Concat | B::JsonArrowText => Some(T::Text),
            B::JsonArrow => Some(T::Jsonb),
            B::VecL2 | B::VecCosine | B::VecInner => Some(T::Float8),
            B::Add | B::Sub | B::Mul | B::Div | B::Mod => {
                let (lt, rt) = (rec(left, lookup)?, rec(right, lookup)?);
                Some(if is_int(&lt) && is_int(&rt) {
                    T::Int8
                } else if (lt == T::Numeric || rt == T::Numeric)
                    && (is_int(&lt) || lt == T::Numeric)
                    && (is_int(&rt) || rt == T::Numeric)
                {
                    T::Numeric
                } else {
                    T::Float8
                })
            }
        },
        Expr::Case {
            when_then,
            else_expr,
            ..
        } => common_expr_type(
            when_then.iter().map(|(_, e)| e).chain(else_expr.as_deref()),
            input_types,
            lookup,
            param_oids,
        ),
        Expr::Aggregate(
            AggCall::CountStar
            | AggCall::Expr {
                func: AggFunc::Count,
                ..
            },
        ) => Some(T::Int8),
        Expr::Aggregate(AggCall::Expr { func, expr, .. }) => {
            let inner = rec(expr, lookup)?;
            Some(match func {
                AggFunc::Count => T::Int8,
                AggFunc::Avg if inner == T::Numeric => T::Numeric,
                AggFunc::Avg => T::Float8,
                AggFunc::Sum if is_int(&inner) => T::Int8,
                AggFunc::Sum if inner == T::Numeric => T::Numeric,
                AggFunc::Sum => T::Float8,
                AggFunc::Min | AggFunc::Max => inner,
            })
        }
        Expr::Function {
            schema, name, args, ..
        } => {
            let lname = name.to_ascii_lowercase();
            if let Some(s) = schema.as_deref() {
                match s.to_ascii_lowercase().as_str() {
                    "pg_catalog" => {}
                    "aws_commons"
                        if lname == "create_sqs_queue_arn" && (1..=3).contains(&args.len()) =>
                    {
                        return Some(T::Text);
                    }
                    "aws_sqs" if lname == "send_message" && (2..=4).contains(&args.len()) => {
                        return Some(T::Text);
                    }
                    _ => return None,
                }
            }
            match lname.as_str() {
                "now" | "clock_timestamp" | "statement_timestamp" | "transaction_timestamp" => {
                    Some(T::Timestamptz)
                }
                "char_length" | "character_length" | "length" | "octet_length" => Some(T::Int4),
                "lower" | "upper" | "trim" | "btrim" | "current_database" | "current_schema"
                | "current_user" | "session_user" | "version" => Some(T::Text),
                "coalesce" => common_expr_type(args, input_types, lookup, param_oids),
                "nullif" | "abs" => args.first().and_then(|e| rec(e, lookup)),
                _ => None,
            }
        }
        Expr::Array(elems) if elems.iter().all(is_null_literal) => {
            Some(T::Array(Box::new(T::Text)))
        }
        Expr::Array(elems) => {
            common_expr_type(elems, input_types, lookup, param_oids).map(|e| T::Array(Box::new(e)))
        }
        Expr::Row(_) => None,
    }
}

/// Map a PostgreSQL parameter type OID to its canonical [`RdbColumnType`].
pub(super) fn pg_oid_to_column_type(oid: u32) -> Option<RdbColumnType> {
    use RdbColumnType as T;
    Some(match oid {
        16 => T::Bool,
        17 => T::Bytea,
        20 => T::Int8,
        21 => T::Int2,
        23 => T::Int4,
        25 | 1043 => T::Text,
        700 => T::Float4,
        701 => T::Float8,
        1114 => T::Timestamp,
        1184 => T::Timestamptz,
        1700 => T::Numeric,
        2950 => T::Uuid,
        3802 => T::Jsonb,
        16385 => T::Vector(None),
        1000 => T::Array(Box::new(T::Bool)),
        1005 => T::Array(Box::new(T::Int2)),
        1007 => T::Array(Box::new(T::Int4)),
        1009 => T::Array(Box::new(T::Text)),
        1016 => T::Array(Box::new(T::Int8)),
        1021 => T::Array(Box::new(T::Float4)),
        1022 => T::Array(Box::new(T::Float8)),
        _ => return None,
    })
}
