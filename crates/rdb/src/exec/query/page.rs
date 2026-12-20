//! Scalar expression and `LIMIT`/`OFFSET` page-clause evaluation helpers.

use crate::{
    expr::{EvalContext, EvalRow, cast::cast_value, eval_expr},
    sql::ast::Expr,
};
use contracts::rdb::{
    RdbColumnType, RdbError, RdbErrorCode, RdbResult, RdbSessionContext, RdbValue,
};

#[derive(Clone, Copy)]
pub(crate) enum PageClause {
    Limit,
    Offset,
}

pub(super) fn eval_scalar_expr(
    expr: &Expr,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<RdbValue> {
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut outbox,
    };
    eval_expr(expr, &EvalRow::empty(), &mut ctx)
}

/// Evaluates a `LIMIT` or `OFFSET` expression: `NULL` resolves to `None` (unbounded/zero),
/// floating-point inputs use the checked `BIGINT` cast (ties-to-even, `22003` on nonfinite/overflow),
/// and negative integers are rejected with SQLSTATE `2201W`/`2201X`.
pub(crate) fn eval_page_clause(
    clause: PageClause,
    expr: Option<&Expr>,
    session: &RdbSessionContext,
    params: &[RdbValue],
    region: &str,
) -> RdbResult<Option<usize>> {
    let Some(e) = expr else {
        return Ok(None);
    };
    let val = eval_scalar_expr(e, session, params, region)?;
    let v = match cast_value(&val, &RdbColumnType::Int8)? {
        RdbValue::Null => return Ok(None),
        RdbValue::Int8(v) => v,
        _ => return Err(RdbError::datatype_mismatch("expected integer value")),
    };
    if v < 0 {
        return Err(match clause {
            PageClause::Limit => RdbError::new(
                RdbErrorCode::InvalidRowCountInLimitClause,
                "LIMIT must not be negative",
            ),
            PageClause::Offset => RdbError::new(
                RdbErrorCode::InvalidRowCountInResultOffsetClause,
                "OFFSET must not be negative",
            ),
        });
    }
    usize::try_from(v)
        .map(Some)
        .map_err(|_| RdbError::invalid_text_rep(format!("value out of range for type bigint: {v}")))
}
