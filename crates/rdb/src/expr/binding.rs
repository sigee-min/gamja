//! Row binding and split-row column resolution for SQL expression evaluation.

use super::slots::{ColumnIndex, resolve_column_index};
use crate::sql::ast::Expr;
use contracts::rdb::{RdbError, RdbResult, RdbValue};

/// Bound column metadata + values for evaluating expressions against a row (or joined row).
pub struct EvalRow<'a> {
    pub columns: &'a [(Option<String>, String)],
    pub values: &'a [RdbValue],
}

impl<'a> EvalRow<'a> {
    pub fn empty() -> Self {
        Self {
            columns: &[],
            values: &[],
        }
    }

    pub fn lookup(&self, table: Option<&str>, col: &str) -> RdbResult<RdbValue> {
        RowLookup::Cols(self.columns)
            .get(self.values, &[], table, col)
            .cloned()
    }
}

pub(super) enum RowLookup<'a, 'b> {
    Cols(&'a [(Option<String>, String)]),
    Aliased(&'b mut ColumnIndex<'a>, &'a str, &'a str),
}

impl RowLookup<'_, '_> {
    pub(super) fn get<'a>(
        &mut self,
        left: &'a [RdbValue],
        right: &'a [RdbValue],
        table: Option<&str>,
        col: &str,
    ) -> RdbResult<&'a RdbValue> {
        match self {
            Self::Cols(cols) => resolve_column_index(cols, table, col).and_then(|i| {
                left.get(i)
                    .or_else(|| right.get(i.checked_sub(left.len())?))
            }),
            Self::Aliased(index, left_alias, right_alias) => match table {
                None => Some(left),
                Some(t) if t == *left_alias => Some(left),
                Some(t) if !right.is_empty() && t == *right_alias => Some(right),
                Some(_) => None,
            }
            .and_then(|target| index.resolve(None, col).and_then(|i| target.get(i))),
        }
        .ok_or_else(|| undefined_column(table, col))
    }
}

/// Exact parser-normalized column scope for one-pass expression binding.
pub(crate) enum BindScope<'a, 'b> {
    Index(&'b mut ColumnIndex<'a>),
    Aliased {
        index: &'b mut ColumnIndex<'a>,
        left_alias: &'a str,
        right_alias: Option<&'a str>,
    },
    Pair {
        lhs: &'b mut ColumnIndex<'a>,
        rhs: &'b mut ColumnIndex<'a>,
        rhs_alias: Option<&'a str>,
    },
}

impl BindScope<'_, '_> {
    fn contains(&mut self, table: Option<&str>, col: &str) -> bool {
        match self {
            Self::Index(idx) => idx.resolve(table, col).is_some(),
            Self::Aliased {
                index,
                left_alias,
                right_alias,
            } => {
                table.is_none_or(|t| t == *left_alias || *right_alias == Some(t))
                    && index.resolve(None, col).is_some()
            }
            Self::Pair {
                lhs,
                rhs,
                rhs_alias,
            } => {
                lhs.resolve(table, col).is_some()
                    || match rhs_alias {
                        Some(alias) => {
                            table.is_none_or(|t| t == *alias) && rhs.resolve(None, col).is_some()
                        }
                        None => rhs.resolve(table, col).is_some(),
                    }
            }
        }
    }
}

pub(crate) fn bind_expr_columns(expr: &Expr, lookup: &mut ColumnIndex<'_>) -> RdbResult<()> {
    bind_expr_in_scope(expr, &mut BindScope::Index(lookup))
}

pub(crate) fn bind_expr_in_scope(expr: &Expr, scope: &mut BindScope<'_, '_>) -> RdbResult<()> {
    if let Expr::Column { table, name } = expr {
        return scope
            .contains(table.as_deref(), name)
            .then_some(())
            .ok_or_else(|| undefined_column(table.as_deref(), name));
    }
    expr.try_for_each_child(|child| bind_expr_in_scope(child, scope))
}

pub(crate) fn undefined_column(table: Option<&str>, col: &str) -> RdbError {
    let message = match table {
        Some(t) => format!("column \"{t}.{col}\" does not exist"),
        None => format!("column \"{col}\" does not exist"),
    };
    RdbError::undefined_column(message)
}
