//! Schema-only `SELECT` projection, `GROUP BY`, `HAVING`, and `ORDER BY` binding shared by
//! `Describe` and `Execute` without evaluating expressions, scanning rows, or sorting.

use super::accum::{expr_has_agg, stmt_has_agg};
use crate::{
    exec::projection::{PlainProjection, ProjectionValue},
    expr::{ColumnIndex, bind_expr_columns, undefined_column},
    sql::ast::{BinaryOp, Expr, OrderByItem, SelectStmt, UnaryOp},
};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbError, RdbErrorCode, RdbResult, RdbValue};

#[derive(Clone, Copy)]
pub(super) enum GroupExpr<'a> {
    Column(usize),
    Expr(&'a Expr),
}

pub(super) enum BoundProj<'a> {
    GroupKey(usize),
    Expr {
        expr: &'a Expr,
        group_keys: Vec<(&'a Expr, usize)>,
    },
}

pub(super) enum OrderKey<'a> {
    Output(usize),
    Fallback(usize),
    Expr {
        expr: &'a Expr,
        group_keys: Vec<(&'a Expr, usize)>,
    },
}

/// Bound `ORDER BY` keys and scope metadata produced without runtime parameters or rows.
pub(super) struct BoundOrderBy<'a> {
    pub(super) keys: Vec<OrderKey<'a>>,
    pub(super) columns: Vec<(Option<String>, String)>,
    pub(super) group_key_indices: Vec<usize>,
}

/// Canonical schema-only binding result for one `SELECT` body.
pub(in crate::exec) struct SelectBinding<'a> {
    pub(in crate::exec) projection: PlainProjection<'a>,
    pub(super) group_keys: Vec<GroupExpr<'a>>,
    pub(super) bound_proj: Vec<BoundProj<'a>>,
    pub(super) bound_having: Option<(&'a Expr, Vec<(&'a Expr, usize)>)>,
    pub(super) order_by: Option<BoundOrderBy<'a>>,
}

/// Bind `SELECT` projection, `GROUP BY`, `HAVING`, and optional `ORDER BY` strictly against
/// `input_cols`/`input_types` and declared `param_oids` without scanning rows or evaluating.
pub(in crate::exec) fn bind_select<'a>(
    stmt: &'a SelectStmt,
    input_cols: &[(Option<String>, String)],
    input_types: &[RdbColumnType],
    param_oids: &[u32],
    has_aggs: Option<bool>,
    bind_order_by: bool,
) -> RdbResult<SelectBinding<'a>> {
    let has_aggs = has_aggs.unwrap_or_else(|| stmt_has_agg(stmt));
    let projection = PlainProjection::new(&stmt.projection, input_cols, input_types, param_oids)?;
    let mut input_lookup = ColumnIndex::new(input_cols);
    let group_keys: Vec<GroupExpr<'_>> = if has_aggs {
        stmt.group_by
            .iter()
            .map(|ge| {
                let raw = match resolve_ordinal("GROUP BY", ge, projection.values().len())? {
                    Some(idx) => match projection.values()[idx] {
                        ProjectionValue::Input(col_idx) => return Ok(GroupExpr::Column(col_idx)),
                        ProjectionValue::Expr { expr, .. } => expr,
                    },
                    None => ge,
                };
                if let Expr::Column { table, name } = raw {
                    return input_lookup
                        .resolve(table.as_deref(), name)
                        .map(GroupExpr::Column)
                        .ok_or_else(|| undefined_column(table.as_deref(), name));
                }
                if expr_has_agg(raw) {
                    return Err(RdbError::syntax(
                        "aggregate functions are not allowed in GROUP BY",
                    ));
                }
                bind_expr_columns(raw, &mut input_lookup)?;
                Ok(GroupExpr::Expr(raw))
            })
            .collect::<RdbResult<_>>()?
    } else {
        Vec::new()
    };
    let order_by = bind_order_by
        .then(|| {
            BoundOrderBy::new(
                &stmt.order_by,
                &projection.columns,
                input_cols,
                has_aggs.then_some(group_keys.as_slice()),
                &mut input_lookup,
            )
        })
        .transpose()?;
    let (bound_proj, bound_having) = if has_aggs {
        // Bind SELECT and HAVING strictly against resolved group keys before reading any rows.
        let proj = projection
            .values()
            .iter()
            .map(|item| match item {
                ProjectionValue::Input(col_idx) => group_keys
                    .iter()
                    .position(|ge| matches!(ge, GroupExpr::Column(c) if c == col_idx))
                    .map(BoundProj::GroupKey)
                    .ok_or_else(|| grouping_error(input_cols, *col_idx)),
                ProjectionValue::Expr { expr, .. } => {
                    let mut bound = Vec::new();
                    bind_group_expr(
                        expr,
                        &group_keys,
                        input_cols,
                        &mut input_lookup,
                        None,
                        &mut bound,
                    )?;
                    Ok(BoundProj::Expr {
                        expr,
                        group_keys: bound,
                    })
                }
            })
            .collect::<RdbResult<_>>()?;
        let having = stmt
            .having
            .as_ref()
            .map(|having| {
                let mut bound = Vec::new();
                bind_group_expr(
                    having,
                    &group_keys,
                    input_cols,
                    &mut input_lookup,
                    None,
                    &mut bound,
                )?;
                Ok::<_, RdbError>((having, bound))
            })
            .transpose()?;
        (proj, having)
    } else {
        (Vec::new(), None)
    };
    Ok(SelectBinding {
        projection,
        group_keys,
        bound_proj,
        bound_having,
        order_by,
    })
}

impl<'a> BoundOrderBy<'a> {
    fn new(
        order_by: &'a [OrderByItem],
        out_cols: &[RdbColumnMeta],
        input_cols: &[(Option<String>, String)],
        group_by: Option<&[GroupExpr<'_>]>,
        input_lookup: &mut ColumnIndex<'_>,
    ) -> RdbResult<Self> {
        let mut columns = Vec::with_capacity(
            out_cols.len() + group_by.map_or(input_cols.len(), <[GroupExpr<'_>]>::len),
        );
        columns.extend(out_cols.iter().map(|c| (None, c.name.clone())));
        let mut group_key_indices = Vec::new();
        match group_by {
            None => columns.extend(input_cols.iter().cloned()),
            Some(exprs) => {
                for (key_idx, expr) in exprs.iter().enumerate() {
                    if let GroupExpr::Column(col_idx) = expr {
                        columns.push(input_cols[*col_idx].clone());
                        group_key_indices.push(key_idx);
                    }
                }
            }
        }
        let mut scope_lookup = ColumnIndex::new(&columns);
        let mut needs_scope = false;
        let keys: Vec<OrderKey<'a>> = order_by
            .iter()
            .map(|item| {
                if let Some(idx) = resolve_ordinal("ORDER BY", &item.expr, out_cols.len())? {
                    return Ok(OrderKey::Output(idx));
                }
                if let Expr::Column { table, name } = &item.expr {
                    return match scope_lookup.resolve(table.as_deref(), name) {
                        Some(slot) if slot < out_cols.len() => Ok(OrderKey::Output(slot)),
                        Some(slot) => {
                            let fb = slot - out_cols.len();
                            Ok(OrderKey::Fallback(if group_by.is_some() {
                                group_key_indices[fb]
                            } else {
                                fb
                            }))
                        }
                        None => Err(undefined_column(table.as_deref(), name)),
                    };
                }
                let mut group_keys = Vec::new();
                let expr_needs_scope = match group_by {
                    Some(exprs) => bind_group_expr(
                        &item.expr,
                        exprs,
                        input_cols,
                        input_lookup,
                        Some(&mut scope_lookup),
                        &mut group_keys,
                    )?,
                    None => {
                        bind_expr_columns(&item.expr, &mut scope_lookup)?;
                        true
                    }
                };
                if group_keys.len() == 1 && std::ptr::eq(group_keys[0].0, &item.expr) {
                    return Ok(OrderKey::Fallback(group_keys[0].1));
                }
                needs_scope |= expr_needs_scope;
                Ok(OrderKey::Expr {
                    expr: &item.expr,
                    group_keys,
                })
            })
            .collect::<RdbResult<_>>()?;
        drop(scope_lookup);
        if !needs_scope {
            columns.clear();
            group_key_indices.clear();
        }
        Ok(Self {
            keys,
            columns,
            group_key_indices,
        })
    }
}

fn resolve_ordinal(clause: &str, expr: &Expr, len: usize) -> RdbResult<Option<usize>> {
    let Expr::Literal(RdbValue::Int8(pos)) = expr else {
        return Ok(None);
    };
    usize::try_from(*pos)
        .ok()
        .and_then(|p| p.checked_sub(1))
        .filter(|&i| i < len)
        .map(Some)
        .ok_or_else(|| RdbError::syntax(format!("{clause} position {pos} is not in select list")))
}

fn grouping_error(columns: &[(Option<String>, String)], col_idx: usize) -> RdbError {
    let (table, name) = &columns[col_idx];
    let col = match table.as_deref() {
        Some(t) => format!("{t}.{name}"),
        None => name.clone(),
    };
    RdbError::grouping_error(format!(
        "column \"{col}\" must appear in the GROUP BY clause or be used in an aggregate function"
    ))
}

fn reject_nested_agg(expr: &Expr) -> RdbResult<()> {
    expr.try_for_each_child(|child| match child {
        Expr::Aggregate(call) => Err(RdbError::new(
            RdbErrorCode::UndefinedFunction,
            format!("function {}() does not exist", call.func().as_str()),
        )),
        _ => reject_nested_agg(child),
    })
}

fn bind_group_expr<'a>(
    expr: &'a Expr,
    group_by: &[GroupExpr<'_>],
    input_cols: &[(Option<String>, String)],
    input_lookup: &mut ColumnIndex<'_>,
    scope_lookup: Option<&mut ColumnIndex<'_>>,
    out: &mut Vec<(&'a Expr, usize)>,
) -> RdbResult<bool> {
    // Aggregate arguments remain scoped to group member rows, not outer group slots.
    if matches!(expr, Expr::Aggregate(_)) {
        reject_nested_agg(expr)?;
        bind_expr_columns(expr, input_lookup)?;
        return Ok(false);
    }
    if let Expr::Column { table, name } = expr {
        if let Some(scope) = scope_lookup {
            scope
                .resolve(table.as_deref(), name)
                .ok_or_else(|| undefined_column(table.as_deref(), name))?;
            return Ok(true);
        }
        let col_idx = input_lookup
            .resolve(table.as_deref(), name)
            .ok_or_else(|| undefined_column(table.as_deref(), name))?;
        let key_idx = group_by
            .iter()
            .position(|ge| matches!(ge, GroupExpr::Column(c) if *c == col_idx))
            .ok_or_else(|| grouping_error(input_cols, col_idx))?;
        out.push((expr, key_idx));
        return Ok(false);
    }
    if let Some(key_idx) = group_by
        .iter()
        .position(|ge| matches!(ge, GroupExpr::Expr(g) if bound_expr_eq(expr, g, input_lookup)))
    {
        out.push((expr, key_idx));
        return Ok(false);
    }
    let mut unbound = false;
    let mut scope_lookup = scope_lookup;
    expr.try_for_each_child(|child| {
        unbound |= bind_group_expr(
            child,
            group_by,
            input_cols,
            input_lookup,
            scope_lookup.as_deref_mut(),
            out,
        )?;
        Ok::<(), RdbError>(())
    })?;
    Ok(unbound)
}

struct Ci<'a>(&'a str);

impl PartialEq for Ci<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

#[derive(PartialEq)]
enum ExprHead<'a> {
    Literal(&'a RdbValue),
    Param(usize),
    Column(usize),
    Unary(UnaryOp),
    Binary(BinaryOp),
    IsNull(bool),
    InList(bool, usize),
    Between(bool),
    Cast(&'a RdbColumnType),
    Case(bool, bool, usize),
    Function(Option<Ci<'a>>, Ci<'a>, bool, bool, usize),
    Array(usize),
    Row(usize),
}

fn unpack<'a>(
    expr: &'a Expr,
    lookup: &mut ColumnIndex<'_>,
    out: &mut Vec<&'a Expr>,
) -> Option<ExprHead<'a>> {
    use Expr as E;
    use ExprHead as H;
    let head = match expr {
        E::Literal(v) => H::Literal(v),
        E::Param(i) => H::Param(*i),
        E::Column { table, name } => H::Column(lookup.resolve(table.as_deref(), name)?),
        E::Unary { op, .. } => H::Unary(*op),
        E::Binary { op, .. } => H::Binary(*op),
        E::IsNull { negated, .. } => H::IsNull(*negated),
        E::InList { list, negated, .. } => H::InList(*negated, list.len()),
        E::Between { negated, .. } => H::Between(*negated),
        E::Cast { target, .. } => H::Cast(target),
        E::Case {
            operand,
            when_then,
            else_expr,
        } => H::Case(operand.is_some(), else_expr.is_some(), when_then.len()),
        E::Function {
            schema,
            name,
            args,
            star,
            distinct,
        } => H::Function(
            schema.as_deref().map(Ci),
            Ci(name),
            *star,
            *distinct,
            args.len(),
        ),
        E::Array(a) => H::Array(a.len()),
        E::Row(a) => H::Row(a.len()),
        E::Aggregate(_) => return None,
    };
    let _ = expr.try_for_each_child(|child| {
        out.push(child);
        Ok::<(), std::convert::Infallible>(())
    });
    Some(head)
}

fn bound_expr_eq(left: &Expr, right: &Expr, lookup: &mut ColumnIndex<'_>) -> bool {
    let (mut ls, mut rs) = (vec![left], vec![right]);
    while let (Some(l), Some(r)) = (ls.pop(), rs.pop()) {
        let Some(lh) = unpack(l, lookup, &mut ls) else {
            return false;
        };
        if unpack(r, lookup, &mut rs).as_ref() != Some(&lh) {
            return false;
        }
    }
    ls.len() == rs.len()
}
