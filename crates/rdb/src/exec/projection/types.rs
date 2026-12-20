//! Static result-column expression type resolution shared by `PlainProjection` callers.

use crate::{
    expr::ColumnIndex,
    sql::ast::{AggCall, AggFunc, BinaryOp, Expr, UnaryOp},
};
use contracts::rdb::{RdbColumnType, RdbError, RdbResult};

fn is_int(ty: &RdbColumnType) -> bool {
    matches!(
        ty,
        RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8
    )
}

fn is_null_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::Literal(v) if v.is_null())
}

fn numeric_rank(ty: &RdbColumnType) -> Option<u8> {
    match ty {
        RdbColumnType::Int2 => Some(0),
        RdbColumnType::Int4 => Some(1),
        RdbColumnType::Int8 => Some(2),
        RdbColumnType::Numeric => Some(3),
        RdbColumnType::Float4 => Some(4),
        RdbColumnType::Float8 => Some(5),
        _ => None,
    }
}

/// Resolve the PostgreSQL-compatible common type of two non-NULL expression types.
fn common_type(a: &RdbColumnType, b: &RdbColumnType) -> Option<RdbColumnType> {
    use RdbColumnType as T;
    if a == b {
        return Some(a.clone());
    }
    match (a, b) {
        (T::Vector(_), T::Vector(None)) | (T::Vector(None), T::Vector(_)) => Some(T::Vector(None)),
        (T::Timestamp, T::Timestamptz) | (T::Timestamptz, T::Timestamp) => Some(T::Timestamptz),
        (T::Array(la), T::Array(lb)) => common_type(la, lb).map(|inner| T::Array(Box::new(inner))),
        _ => {
            let (ra, rb) = (numeric_rank(a)?, numeric_rank(b)?);
            // PostgreSQL promotes `numeric` + `float4` to `float8` (preferred numeric type).
            if (ra == 3 && rb == 4) || (ra == 4 && rb == 3) {
                Some(T::Float8)
            } else if ra >= rb {
                Some(a.clone())
            } else {
                Some(b.clone())
            }
        }
    }
}

fn common_expr_type<'a>(
    ctx: &str,
    exprs: impl IntoIterator<Item = &'a Expr>,
    input_types: &[RdbColumnType],
    lookup: &mut ColumnIndex<'_>,
    param_oids: &[u32],
) -> RdbResult<Option<RdbColumnType>> {
    let mut ty: Option<RdbColumnType> = None;
    let mut saw_unknown = false;
    for expr in exprs.into_iter().filter(|e| !is_null_literal(e)) {
        let Some(next) = resolve_expr_type(expr, input_types, lookup, param_oids)? else {
            saw_unknown = true;
            continue;
        };
        ty = Some(match ty {
            None => next,
            Some(prev) => common_type(&prev, &next).ok_or_else(|| {
                RdbError::datatype_mismatch(format!(
                    "{ctx} types {} and {} cannot be matched",
                    prev.pg_type_name(),
                    next.pg_type_name()
                ))
            })?,
        });
    }
    Ok(if saw_unknown { None } else { ty })
}

/// Resolve an expression's output column type from bound inputs, parameter OIDs, and
/// operator/function/aggregate rules without evaluating expressions or scanning rows.
/// Returns `Ok(None)` when the type cannot be determined statically.
pub(super) fn resolve_expr_type(
    expr: &Expr,
    input_types: &[RdbColumnType],
    lookup: &mut ColumnIndex<'_>,
    param_oids: &[u32],
) -> RdbResult<Option<RdbColumnType>> {
    use BinaryOp as B;
    use RdbColumnType as T;
    let rec = |e, l: &mut ColumnIndex<'_>| resolve_expr_type(e, input_types, l, param_oids);
    match expr {
        Expr::Literal(v) => Ok((!v.is_null()).then(|| v.inferred_type())),
        Expr::Param(idx) => Ok(param_oids
            .get(idx.saturating_sub(1))
            .copied()
            .and_then(pg_oid_to_column_type)),
        Expr::Column { table, name } => Ok(lookup
            .resolve(table.as_deref(), name)
            .and_then(|i| input_types.get(i).cloned())),
        Expr::Cast { target, .. } => Ok(Some(target.clone())),
        Expr::IsNull { .. } | Expr::InList { .. } | Expr::Between { .. } => Ok(Some(T::Bool)),
        Expr::Unary {
            op: UnaryOp::Not, ..
        } => Ok(Some(T::Bool)),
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
            | B::ILike => Ok(Some(T::Bool)),
            B::Concat | B::JsonArrowText => Ok(Some(T::Text)),
            B::JsonArrow => Ok(Some(T::Jsonb)),
            B::VecL2 | B::VecCosine | B::VecInner => Ok(Some(T::Float8)),
            B::Add | B::Sub | B::Mul | B::Div | B::Mod => {
                let (Some(lt), Some(rt)) = (rec(left, lookup)?, rec(right, lookup)?) else {
                    return Ok(None);
                };
                Ok(Some(if is_int(&lt) && is_int(&rt) {
                    T::Int8
                } else if (lt == T::Numeric || rt == T::Numeric)
                    && (is_int(&lt) || lt == T::Numeric)
                    && (is_int(&rt) || rt == T::Numeric)
                {
                    T::Numeric
                } else {
                    T::Float8
                }))
            }
        },
        Expr::Case {
            when_then,
            else_expr,
            ..
        } => common_expr_type(
            "CASE",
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
        ) => Ok(Some(T::Int8)),
        Expr::Aggregate(AggCall::Expr { func, expr, .. }) => {
            let Some(inner) = rec(expr, lookup)? else {
                return Ok(None);
            };
            Ok(Some(match func {
                AggFunc::Count => T::Int8,
                AggFunc::Avg if inner == T::Numeric => T::Numeric,
                AggFunc::Avg => T::Float8,
                AggFunc::Sum if is_int(&inner) => T::Int8,
                AggFunc::Sum if inner == T::Numeric => T::Numeric,
                AggFunc::Sum => T::Float8,
                AggFunc::Min | AggFunc::Max => inner,
            }))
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
                        return Ok(Some(T::Text));
                    }
                    "aws_sqs" if lname == "send_message" && (2..=4).contains(&args.len()) => {
                        return Ok(Some(T::Text));
                    }
                    _ => return Ok(None),
                }
            }
            match lname.as_str() {
                "now" | "clock_timestamp" | "statement_timestamp" | "transaction_timestamp" => {
                    Ok(Some(T::Timestamptz))
                }
                "char_length" | "character_length" | "length" | "octet_length" => Ok(Some(T::Int4)),
                "lower" | "upper" | "trim" | "btrim" | "current_database" | "current_schema"
                | "current_user" | "session_user" | "version" => Ok(Some(T::Text)),
                "coalesce" => common_expr_type("COALESCE", args, input_types, lookup, param_oids),
                "nullif" | "abs" => args.first().map_or(Ok(None), |e| rec(e, lookup)),
                _ => Ok(None),
            }
        }
        Expr::Array(elems) if elems.iter().all(is_null_literal) => {
            Ok(Some(T::Array(Box::new(T::Text))))
        }
        Expr::Array(elems) => {
            Ok(
                common_expr_type("ARRAY", elems, input_types, lookup, param_oids)?
                    .map(|e| T::Array(Box::new(e))),
            )
        }
        Expr::Row(_) => Ok(None),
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
