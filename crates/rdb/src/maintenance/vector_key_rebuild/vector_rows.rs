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
use contracts::{
    rdb::{RdbColumnType, RdbValue},
    slab::SlabPort,
};
use volume::Snapshot;

/// Phase-specific exit codes and diagnostic prefixes for [`for_each_vector_row`].
#[derive(Clone, Copy)]
pub(super) struct VectorRowErrors {
    context: &'static str,
    invalid: ExitCode,
    scan: (ExitCode, &'static str),
    decode: (ExitCode, &'static str),
}

impl VectorRowErrors {
    pub(super) const REBUILD: Self = Self {
        context: "vector rebuild index",
        invalid: ExitCode::SourceUnsafe,
        scan: (ExitCode::IoError, "scan target vec rows"),
        decode: (ExitCode::ToastError, "decode target vec row"),
    };

    pub(super) const VERIFY: Self = Self {
        context: "vector index",
        invalid: ExitCode::VerificationFailed,
        scan: (ExitCode::VerificationFailed, "scan vec table"),
        decode: (ExitCode::VerificationFailed, "decode vec row"),
    };
}

/// Scan non-null vector rows for `ix` on `snap`/`slab` and invoke `visit(target_pk, vector)`.
///
/// Validates `ix` against the exact single-column non-unique vector contract before scanning
/// (including empty tables) and rejects missing slots or non-vector, non-NULL values.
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
    let ix_label = format!(
        "{} \"{}\" ({}, {})",
        errors.context, ix.name, ix.db_id, ix.index_oid
    );
    let invalid =
        |reason: String| MaintenanceError::new(errors.invalid, format!("{ix_label}: {reason}"));
    let root_db_id = catalog_pin.root_of(ix.db_id).unwrap_or(ix.db_id);
    let branch_id = catalog_pin
        .databases
        .iter()
        .find(|d| d.db_id == ix.db_id)
        .and_then(|d| d.branch_id.as_deref());
    let tbl = catalog_pin
        .resolve_table(root_db_id, ix.table_oid, branch_id)
        .ok_or_else(|| invalid(format!("missing table {}", ix.table_oid)))?;
    if ix.unique {
        return Err(invalid("must be non-unique".into()));
    }
    let [col_name] = ix.columns.as_slice() else {
        return Err(invalid(format!(
            "must cover exactly one column, got {}",
            ix.columns.len()
        )));
    };
    let col_idx = tbl.column_index_exact(col_name).ok_or_else(|| {
        invalid(format!(
            "column \"{col_name}\" does not exist (exact match required)"
        ))
    })?;
    let col_type = &tbl.columns[col_idx].col_type;
    if !matches!(col_type, RdbColumnType::Vector(_)) {
        return Err(invalid(format!(
            "column \"{col_name}\" must be vector type, got {col_type:?}"
        )));
    }
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    let prefix = table_row_prefix(root_db_id, ix.table_oid);
    let entries = scan_prefix_all(snap, branch_id, None, &prefix).map_err(|e| {
        MaintenanceError::new(errors.scan.0, format!("{ix_label} {}: {e}", errors.scan.1))
    })?;
    for (k, v) in entries {
        let mut vals = decode_tuple(&v, &col_types, &missing, slab).map_err(|e| {
            MaintenanceError::new(
                errors.decode.0,
                format!("{ix_label} {}: {e}", errors.decode.1),
            )
        })?;
        match vals.get(col_idx) {
            Some(RdbValue::Null) => continue,
            Some(RdbValue::Vector(_)) => {}
            Some(other) => {
                return Err(invalid(format!(
                    "expected vector or NULL in column \"{col_name}\", got {:?}",
                    other.inferred_type()
                )));
            }
            None => {
                return Err(invalid(format!(
                    "missing value slot {col_idx} for column \"{col_name}\""
                )));
            }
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
