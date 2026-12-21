//! Shared pinned vector-row scan, tuple hydration, and target primary-key derivation.

use super::{CatalogPin, ExitCode, MaintenanceError};
use crate::{
    catalog::{IndexMeta, IndexMethod},
    expr::prepare_missing_defaults,
    storage::{
        branch_io::scan_prefix_all,
        keys::{encode_order_key_into, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::{rdb::RdbValue, slab::SlabPort};
use volume::Snapshot;

/// Phase-specific exit codes and diagnostic prefixes for [`for_each_vector_row`].
#[derive(Clone, Copy)]
pub(super) struct VectorRowErrors {
    missing_table: (ExitCode, &'static str),
    missing_column: (ExitCode, &'static str),
    scan: (ExitCode, &'static str),
    decode: (ExitCode, &'static str),
}

impl VectorRowErrors {
    pub(super) const REBUILD: Self = Self {
        missing_table: (ExitCode::SourceUnsafe, "missing table for vector rebuild"),
        missing_column: (ExitCode::SourceUnsafe, "vector index column missing"),
        scan: (ExitCode::IoError, "scan target vec rows"),
        decode: (ExitCode::ToastError, "decode target vec row"),
    };

    pub(super) const VERIFY: Self = Self {
        missing_table: (
            ExitCode::VerificationFailed,
            "missing table for vector index",
        ),
        missing_column: (ExitCode::VerificationFailed, "vector index missing column"),
        scan: (ExitCode::VerificationFailed, "scan vec table"),
        decode: (ExitCode::VerificationFailed, "decode vec row"),
    };
}

/// Scan non-null vector rows for `ix` on `snap`/`slab` and invoke `visit(target_pk, vector)`.
///
/// Target PK bytes use the rowid suffix when the table has no primary key and canonical
/// borrowed-value encoding (`ordered_vector_f32`) otherwise.
pub(super) fn for_each_vector_row(
    snap: &Snapshot,
    catalog_pin: &CatalogPin,
    ix: &IndexMeta,
    slab: &dyn SlabPort,
    errors: VectorRowErrors,
    mut visit: impl FnMut(Vec<u8>, &mut Vec<f32>),
) -> Result<(), MaintenanceError> {
    if !matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
        return Ok(());
    }
    let root_db_id = catalog_pin.root_of(ix.db_id).unwrap_or(ix.db_id);
    let branch_id = catalog_pin
        .databases
        .iter()
        .find(|d| d.db_id == ix.db_id)
        .and_then(|d| d.branch_id.as_deref());
    let tbl = catalog_pin
        .resolve_table(root_db_id, ix.table_oid, branch_id)
        .ok_or_else(|| MaintenanceError::new(errors.missing_table.0, errors.missing_table.1))?;
    let col_idx = ix
        .columns
        .first()
        .and_then(|c| tbl.column_index(c))
        .ok_or_else(|| MaintenanceError::new(errors.missing_column.0, errors.missing_column.1))?;
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    let prefix = table_row_prefix(root_db_id, ix.table_oid);
    let entries = scan_prefix_all(snap, branch_id, None, &prefix)
        .map_err(|e| MaintenanceError::new(errors.scan.0, format!("{}: {e}", errors.scan.1)))?;
    for (k, v) in entries {
        let mut vals = decode_tuple(&v, &col_types, &missing, slab).map_err(|e| {
            MaintenanceError::new(errors.decode.0, format!("{}: {e}", errors.decode.1))
        })?;
        if !matches!(vals.get(col_idx), Some(RdbValue::Vector(_))) {
            continue;
        }
        let pk = if tbl.primary_key_cols.is_empty() {
            k[prefix.len()..].to_vec()
        } else {
            let mut pk = Vec::new();
            encode_order_key_into(&mut pk, tbl.primary_key_cols.iter().map(|&i| &vals[i]));
            pk
        };
        if let Some(RdbValue::Vector(vec)) = vals.get_mut(col_idx) {
            visit(pk, vec);
        }
    }
    Ok(())
}
