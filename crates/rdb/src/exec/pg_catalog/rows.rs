//! Shared row shape, column construction, and result constructor for virtual catalog views.

use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbRow, RdbValue};

/// Virtual table scan result `(column_metas, rows)`.
pub(crate) struct VirtualTableData {
    pub(crate) columns: Vec<RdbColumnMeta>,
    pub(crate) rows: Vec<RdbRow>,
}

/// Wrap column values into a virtual catalog row.
pub(super) fn row(values: impl Into<Vec<RdbValue>>) -> RdbRow {
    RdbRow {
        values: values.into(),
    }
}

/// Assemble a [`VirtualTableData`] from nullable `(name, type)` column definitions and rows.
pub(super) fn vtable<'a>(
    cols: impl IntoIterator<Item = (&'a str, RdbColumnType)>,
    rows: Vec<RdbRow>,
) -> VirtualTableData {
    VirtualTableData {
        columns: cols
            .into_iter()
            .map(|(name, ty)| RdbColumnMeta::simple(name, ty, true))
            .collect(),
        rows,
    }
}
