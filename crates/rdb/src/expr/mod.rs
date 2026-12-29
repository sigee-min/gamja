//! SQL expression evaluator supporting arithmetic, 3-valued boolean logic, `IN`/`BETWEEN`/`LIKE`,
//! `CASE WHEN`, JSONB `->`/`->>`, `pgvector` `<->`/`<=>`/`<#>`, `COALESCE`, `NOW()`,
//! `aws_commons.create_sqs_queue_arn`, and `aws_sqs.send_message` transactional outbox staging.

mod binding;
pub mod cast;
pub(crate) mod decimal;
mod evaluator;
mod immutable;
pub(crate) mod jsonb;
mod operators;
mod probe;
mod slots;

use crate::sql::ast::{AggCall, Expr};
pub(crate) use binding::EvalRow;
use binding::RowLookup;
pub(crate) use binding::{BindScope, bind_expr_columns, bind_expr_in_scope, undefined_column};
use cast::cast_value;
use contracts::rdb::{RdbOutboxMessage, RdbResult, RdbSessionContext, RdbValue};
use evaluator::eval_with;
pub(crate) use immutable::validate_immutable_expr;
pub(crate) use operators::{as_bool, integer_overflow};
pub(crate) use probe::probe_slots;
pub(crate) use slots::{ColumnIndex, resolve_column_index};

/// Evaluation context carrying bound `$N` parameters, session metadata, region, and outbox collector.
pub(crate) struct EvalContext<'a> {
    pub(crate) session: &'a RdbSessionContext,
    pub(crate) params: &'a [RdbValue],
    pub(crate) region: &'a str,
    pub(crate) outbox: &'a mut Vec<RdbOutboxMessage>,
}

pub(crate) type AggEvalFn<'a> =
    dyn FnMut(&AggCall, &mut EvalContext<'_>) -> RdbResult<RdbValue> + 'a;

pub(crate) type BoundExprFn<'a> = dyn Fn(&Expr) -> Option<RdbValue> + 'a;

/// Evaluate `expr` against `row` and `ctx`.
pub(crate) fn eval_expr(
    expr: &Expr,
    row: &EvalRow<'_>,
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    eval_expr_joined(expr, row.columns, row.values, &[], ctx)
}

/// Evaluate `expr` against split left/right row slices without materializing a combined row.
pub(crate) fn eval_expr_joined(
    expr: &Expr,
    columns: &[(Option<String>, String)],
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    eval_with::<false>(expr, RowLookup::Cols(columns), left, right, ctx, None, None)
}

/// Evaluate `expr` against split left/right rows sharing a table schema via `index`.
pub(crate) fn eval_expr_aliased<'a>(
    expr: &Expr,
    index: &mut ColumnIndex<'a>,
    left_alias: &'a str,
    right_alias: &'a str,
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    let lookup = RowLookup::Aliased(index, left_alias, right_alias);
    eval_with::<false>(expr, lookup, left, right, ctx, None, None)
}

/// Evaluate `expr` using scalar semantics while resolving aggregate calls via `eval_agg`
/// and optional prebound subtrees via `resolve_bound`.
pub(crate) fn eval_expr_with_agg(
    expr: &Expr,
    row: &EvalRow<'_>,
    ctx: &mut EvalContext<'_>,
    resolve_bound: Option<&BoundExprFn<'_>>,
    eval_agg: &mut AggEvalFn<'_>,
) -> RdbResult<RdbValue> {
    let (cols, vals) = (RowLookup::Cols(row.columns), row.values);
    if resolve_bound.is_some() {
        eval_with::<true>(expr, cols, vals, &[], ctx, resolve_bound, Some(eval_agg))
    } else {
        eval_with::<false>(expr, cols, vals, &[], ctx, None, Some(eval_agg))
    }
}

/// Evaluate a column's `default_sql` as a pure immutable constant typed to `col.col_type`.
/// Returns `RdbValue::Null` when `default_sql` is absent.
pub(crate) fn eval_immutable_default(col: &crate::catalog::ColumnDef) -> RdbResult<RdbValue> {
    let Some(def_sql) = &col.default_sql else {
        return Ok(RdbValue::Null);
    };
    let expr = crate::sql::parse_expr_str(def_sql)?;
    validate_immutable_expr(&expr, None)?;
    // `validate_immutable_expr` guarantees no session/param/region/outbox/clock access.
    let session = RdbSessionContext::default();
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session: &session,
        params: &[],
        region: "",
        outbox: &mut outbox,
    };
    let val = eval_expr(&expr, &EvalRow::empty(), &mut ctx)?;
    cast_value(&val, &col.col_type)
}

/// Precompute once-evaluated immutable missing-column values for `tbl`.
/// Dynamic/volatile defaults and sequence columns resolve to `RdbValue::Null` here and are
/// never materialized as fake constants (they are physically stored on every row that uses them).
pub(crate) fn prepare_missing_defaults(tbl: &crate::catalog::TableMeta) -> Vec<RdbValue> {
    if tbl
        .columns
        .iter()
        .all(|c| c.default_sql.is_none() || c.is_serial || c.is_identity)
    {
        return Vec::new();
    }
    tbl.columns
        .iter()
        .map(|col| {
            if col.is_serial || col.is_identity || col.default_sql.is_none() {
                RdbValue::Null
            } else {
                eval_immutable_default(col).unwrap_or(RdbValue::Null)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
