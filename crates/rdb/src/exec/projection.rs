//! Row projection evaluation helpers shared across SQL `SELECT` and DML `RETURNING`.

use crate::{
    catalog::TableMeta,
    exec::query,
    expr::{EvalContext, EvalRow, eval_expr, resolve_column_index},
    sql::ast::{AggCall, Expr, SelectItem},
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbError, RdbQueryResult, RdbResult, RdbTxId,
    RdbValue,
};

pub(crate) fn empty_result(tag: RdbCommandTag, tx_id: Option<RdbTxId>) -> RdbQueryResult {
    RdbQueryResult::empty(tag, tx_id)
}

pub(crate) fn table_eval_columns(
    tbl: &TableMeta,
    alias: Option<&str>,
) -> Vec<(Option<String>, String)> {
    let qualifier = alias.unwrap_or(&tbl.name).to_owned();
    tbl.columns
        .iter()
        .map(|c| (Some(qualifier.clone()), c.name.clone()))
        .collect()
}

#[derive(Clone, Copy)]
pub(super) enum ProjectionValue<'a> {
    Input(usize),
    Expr { expr: &'a Expr, infer_type: bool },
}

/// Bound SELECT/RETURNING projection shared by plain, grouped, and capped queries.
pub(super) struct PlainProjection<'a> {
    pub(super) columns: Vec<RdbColumnMeta>,
    values: Vec<ProjectionValue<'a>>,
}

fn undefined_column(table: Option<&str>, name: &str) -> RdbError {
    let display = table.map_or_else(|| name.to_owned(), |t| format!("{t}.{name}"));
    RdbError::undefined_column(format!("column \"{display}\" does not exist"))
}

fn bind_expr_columns(expr: &Expr, input_columns: &[(Option<String>, String)]) -> RdbResult<()> {
    let bind = |e: &Expr| bind_expr_columns(e, input_columns);
    match expr {
        Expr::Literal(_) | Expr::Param(_) => Ok(()),
        Expr::Column { table, name } => resolve_column_index(input_columns, table.as_deref(), name)
            .map(|_| ())
            .ok_or_else(|| undefined_column(table.as_deref(), name)),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            bind(expr)
        }
        Expr::Binary { left, right, .. } => {
            bind(left)?;
            bind(right)
        }
        Expr::InList { expr, list, .. } => {
            bind(expr)?;
            list.iter().try_for_each(bind)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            bind(expr)?;
            bind(low)?;
            bind(high)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().map_or(Ok(()), bind)?;
            for (cond, res) in when_then {
                bind(cond)?;
                bind(res)?;
            }
            else_expr.as_deref().map_or(Ok(()), bind)
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => {
            args.iter().try_for_each(bind)
        }
        Expr::Aggregate(call) => match call {
            AggCall::CountStar => Ok(()),
            AggCall::Expr { expr, .. } => bind(expr),
        },
    }
}

impl<'a> PlainProjection<'a> {
    pub(super) fn new(
        items: &'a [SelectItem],
        input_columns: &[(Option<String>, String)],
        input_types: &[RdbColumnType],
    ) -> RdbResult<Self> {
        let mut columns = Vec::new();
        let mut values = Vec::new();
        for item in items {
            match item {
                SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                    let mut matched = false;
                    for (idx, ((qualifier, name), ty)) in
                        input_columns.iter().zip(input_types).enumerate()
                    {
                        if let SelectItem::QualifiedWildcard(wanted) = item
                            && !qualifier
                                .as_deref()
                                .is_some_and(|q| q.eq_ignore_ascii_case(wanted))
                        {
                            continue;
                        }
                        matched = true;
                        columns.push(RdbColumnMeta::simple(name, ty.clone(), true));
                        values.push(ProjectionValue::Input(idx));
                    }
                    if let SelectItem::QualifiedWildcard(wanted) = item
                        && !matched
                    {
                        return Err(RdbError::undefined_table(format!(
                            "missing FROM-clause entry for table \"{wanted}\""
                        )));
                    }
                }
                SelectItem::Expr { expr, alias } => {
                    let col_name = alias
                        .clone()
                        .unwrap_or_else(|| query::default_expr_name(expr));
                    if let Expr::Column { table, name } = expr {
                        let (idx, ty) = resolve_column_index(input_columns, table.as_deref(), name)
                            .and_then(|idx| Some((idx, input_types.get(idx)?)))
                            .ok_or_else(|| undefined_column(table.as_deref(), name))?;
                        columns.push(RdbColumnMeta::simple(col_name, ty.clone(), true));
                        values.push(ProjectionValue::Input(idx));
                    } else {
                        bind_expr_columns(expr, input_columns)?;
                        let (col_type, infer_type) = match expr {
                            Expr::Cast { target, .. } => (target.clone(), false),
                            _ => (RdbColumnType::Text, true),
                        };
                        columns.push(RdbColumnMeta::simple(col_name, col_type, true));
                        values.push(ProjectionValue::Expr { expr, infer_type });
                    }
                }
            }
        }
        Ok(Self { columns, values })
    }

    pub(super) fn values(&self) -> &[ProjectionValue<'a>] {
        &self.values
    }

    pub(super) fn eval_row(
        &self,
        row: &EvalRow<'_>,
        ctx: &mut EvalContext<'_>,
    ) -> RdbResult<Vec<RdbValue>> {
        self.values
            .iter()
            .map(|value| match value {
                ProjectionValue::Input(idx) => Ok(row.values[*idx].clone()),
                ProjectionValue::Expr { expr, .. } => eval_expr(expr, row, ctx),
            })
            .collect()
    }

    /// Infer unresolved expression types from non-NULL values without overwriting declared types.
    pub(super) fn inferred_columns(&self, row: &[RdbValue]) -> Option<Vec<RdbColumnMeta>> {
        let mut inferred = None;
        for (idx, (source, value)) in self.values.iter().zip(row).enumerate() {
            if matches!(
                source,
                ProjectionValue::Expr {
                    infer_type: true,
                    ..
                }
            ) && !value.is_null()
            {
                let ty = value.inferred_type();
                if ty != self.columns[idx].col_type {
                    let columns = inferred.get_or_insert_with(|| self.columns.clone());
                    columns[idx].type_oid = ty.pg_type_oid();
                    columns[idx].col_type = ty;
                }
            }
        }
        inferred
    }
}
