//! Row binding and split-row column resolution for SQL expression evaluation.

use super::slots::{ColumnIndex, resolve_column_index};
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
                Some(t) if t.eq_ignore_ascii_case(left_alias) => Some(left),
                Some(t) if !right.is_empty() && t.eq_ignore_ascii_case(right_alias) => Some(right),
                Some(_) => None,
            }
            .and_then(|target| index.resolve(None, col).and_then(|i| target.get(i))),
        }
        .ok_or_else(|| undefined_column(table, col))
    }
}

pub(crate) fn undefined_column(table: Option<&str>, col: &str) -> RdbError {
    let message = match table {
        Some(t) => format!("column \"{t}.{col}\" does not exist"),
        None => format!("column \"{col}\" does not exist"),
    };
    RdbError::undefined_column(message)
}
