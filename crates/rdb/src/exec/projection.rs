//! Row projection evaluation and metadata resolution shared across `SELECT`, `RETURNING`, and `Describe`.

mod types;

use crate::{
    catalog::TableMeta,
    exec::query,
    expr::{
        ColumnIndex, EvalContext, EvalRow, bind_expr_columns, cast::cast_value, eval_expr,
        undefined_column,
    },
    sql::ast::{Expr, SelectItem},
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

impl<'a> PlainProjection<'a> {
    pub(super) fn new(
        items: &'a [SelectItem],
        input_columns: &[(Option<String>, String)],
        input_types: &[RdbColumnType],
        param_oids: &[u32],
    ) -> RdbResult<Self> {
        let mut columns = Vec::new();
        let mut values = Vec::new();
        let mut lookup = ColumnIndex::new(input_columns);
        for item in items {
            match item {
                SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                    let mut matched = false;
                    for (idx, ((qualifier, name), ty)) in
                        input_columns.iter().zip(input_types).enumerate()
                    {
                        if let SelectItem::QualifiedWildcard(wanted) = item
                            && qualifier.as_deref() != Some(wanted.as_str())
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
                        let (idx, ty) = lookup
                            .resolve(table.as_deref(), name)
                            .and_then(|idx| Some((idx, input_types.get(idx)?)))
                            .ok_or_else(|| undefined_column(table.as_deref(), name))?;
                        columns.push(RdbColumnMeta::simple(col_name, ty.clone(), true));
                        values.push(ProjectionValue::Input(idx));
                    } else {
                        bind_expr_columns(expr, &mut lookup)?;
                        let (col_type, infer_type) = match types::resolve_expr_type(
                            expr,
                            input_types,
                            &mut lookup,
                            param_oids,
                        )? {
                            Some(ty) => (ty, false),
                            None => (RdbColumnType::Text, true),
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

    /// Convert an evaluated expression value to its resolved output column type.
    pub(super) fn coerce_value(&self, idx: usize, val: RdbValue) -> RdbResult<RdbValue> {
        match self.values[idx] {
            ProjectionValue::Expr {
                infer_type: false, ..
            } if !val.is_null()
                && val.inferred_type() != self.columns[idx].col_type
                && !matches!(
                    (&val, &self.columns[idx].col_type),
                    (RdbValue::Vector(_), RdbColumnType::Vector(None))
                ) =>
            {
                cast_value(&val, &self.columns[idx].col_type)
            }
            _ => Ok(val),
        }
    }

    pub(super) fn eval_row(
        &self,
        row: &EvalRow<'_>,
        ctx: &mut EvalContext<'_>,
    ) -> RdbResult<Vec<RdbValue>> {
        self.values
            .iter()
            .enumerate()
            .map(|(idx, value)| match value {
                ProjectionValue::Input(col_idx) => Ok(row.values[*col_idx].clone()),
                ProjectionValue::Expr { expr, .. } => {
                    self.coerce_value(idx, eval_expr(expr, row, ctx)?)
                }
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
