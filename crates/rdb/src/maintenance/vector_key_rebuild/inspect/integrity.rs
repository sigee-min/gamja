//! Foreign-key referential integrity verification and bit-exact logical checksums.

use super::{CatalogPin, ExitCode, MaintenanceError, PlannedMarker, PlannedRow, ScopeKind};
use crate::{catalog::TableConstraint, storage::keys::encode_target_order_key};
use contracts::rdb::RdbValue;
use std::collections::{BTreeMap, BTreeSet};

/// Bit-exact tuple digest used for source-vs-destination bijection verification
/// (independent of physical key bytes and `BOUND` TOAST incarnation headers).
pub(in crate::maintenance::vector_key_rebuild) fn hash_values_bit_exact(
    values: &[RdbValue],
    out: &mut blake3::Hasher,
) {
    out.update(&(values.len() as u32).to_be_bytes());
    for v in values {
        hash_value_bit_exact(v, out);
    }
}

fn hash_value_bit_exact(v: &RdbValue, out: &mut blake3::Hasher) {
    match v {
        RdbValue::Null => {
            out.update(&[0]);
        }
        RdbValue::Bool(b) => {
            out.update(&[1, u8::from(*b)]);
        }
        RdbValue::Int2(x) => {
            out.update(&[2]);
            out.update(&x.to_be_bytes());
        }
        RdbValue::Int4(x) => {
            out.update(&[3]);
            out.update(&x.to_be_bytes());
        }
        RdbValue::Int8(x) => {
            out.update(&[4]);
            out.update(&x.to_be_bytes());
        }
        RdbValue::Float4(x) => {
            out.update(&[5]);
            out.update(&x.to_bits().to_be_bytes());
        }
        RdbValue::Float8(x) => {
            out.update(&[6]);
            out.update(&x.to_bits().to_be_bytes());
        }
        RdbValue::Numeric(s) => {
            out.update(&[7]);
            out.update(&(s.len() as u32).to_be_bytes());
            out.update(s.as_bytes());
        }
        RdbValue::Text(s) => {
            out.update(&[8]);
            out.update(&(s.len() as u32).to_be_bytes());
            out.update(s.as_bytes());
        }
        RdbValue::Jsonb(s) => {
            out.update(&[9]);
            out.update(&(s.len() as u32).to_be_bytes());
            out.update(s.as_bytes());
        }
        RdbValue::Bytea(b) => {
            out.update(&[10]);
            out.update(&(b.len() as u32).to_be_bytes());
            out.update(b);
        }
        RdbValue::Uuid(u) => {
            out.update(&[11]);
            out.update(u);
        }
        RdbValue::Timestamp(t) => {
            out.update(&[12]);
            out.update(&t.to_be_bytes());
        }
        RdbValue::Timestamptz(t) => {
            out.update(&[13]);
            out.update(&t.to_be_bytes());
        }
        RdbValue::Vector(vec) => {
            out.update(&[14]);
            out.update(&(vec.len() as u32).to_be_bytes());
            for &x in vec {
                out.update(&x.to_bits().to_be_bytes());
            }
        }
        RdbValue::Array(elems) => {
            out.update(&[15]);
            hash_values_bit_exact(elems, out);
        }
    }
}

/// Verify all foreign-key targets exist in `Main` under the target signed-zero encoding.
pub(super) fn verify_main_fks(
    catalog_pin: &CatalogPin,
    rows: &[PlannedRow],
) -> Result<(), MaintenanceError> {
    let mut target_sets: BTreeMap<(u32, u32, Vec<usize>), BTreeSet<Vec<u8>>> = BTreeMap::new();
    let main_rows: Vec<&PlannedRow> = rows.iter().filter(|r| r.scope == ScopeKind::Main).collect();
    for r in &main_rows {
        let Some(tbl) = catalog_pin.resolve_table(r.root_db_id, r.table_oid, None) else {
            continue;
        };
        for con in &tbl.constraints {
            let TableConstraint::ForeignKey {
                name,
                columns,
                ref_schema,
                ref_table,
                ref_columns,
            } = con
            else {
                continue;
            };
            let parent = catalog_pin
                .tables
                .iter()
                .find(|t| {
                    catalog_pin.root_of(t.db_id) == Some(r.root_db_id)
                        && t.schema_name.eq_ignore_ascii_case(ref_schema)
                        && t.name.eq_ignore_ascii_case(ref_table)
                })
                .ok_or_else(|| {
                    MaintenanceError::new(
                        ExitCode::SourceUnsafe,
                        format!("FK \"{name}\" references missing table {ref_schema}.{ref_table}"),
                    )
                })?;
            let child_indices: Vec<usize> =
                columns.iter().filter_map(|c| tbl.column_index(c)).collect();
            let ref_indices: Vec<usize> = if ref_columns.is_empty() {
                parent.primary_key_cols.clone()
            } else {
                ref_columns
                    .iter()
                    .filter_map(|c| parent.column_index(c))
                    .collect()
            };
            if child_indices.len() != columns.len() || ref_indices.len() != child_indices.len() {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("FK \"{name}\" column mismatch"),
                ));
            }
            if child_indices.iter().any(|&i| r.values[i].is_null()) {
                continue;
            }
            let set_key = (r.root_db_id, parent.table_oid, ref_indices.clone());
            let parent_keys = target_sets.entry(set_key).or_insert_with(|| {
                main_rows
                    .iter()
                    .filter(|pr| pr.root_db_id == r.root_db_id && pr.table_oid == parent.table_oid)
                    .map(|pr| {
                        let vals: Vec<RdbValue> =
                            ref_indices.iter().map(|&i| pr.values[i].clone()).collect();
                        encode_target_order_key(&vals)
                    })
                    .collect()
            });
            let fk_vals: Vec<RdbValue> =
                child_indices.iter().map(|&i| r.values[i].clone()).collect();
            let encoded = encode_target_order_key(&fk_vals);
            if !parent_keys.contains(&encoded) {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!(
                        "FK \"{name}\" on {}.{} references missing parent key in {}.{}",
                        tbl.schema_name, tbl.name, parent.schema_name, parent.name
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Compute a deterministic logical checksum over hydrated tuples, markers, and sequences
/// (independent of physical key bytes).
pub(super) fn compute_logical_checksum(
    rows: &[PlannedRow],
    markers: &[PlannedMarker],
    sequences: &[(Vec<u8>, Vec<u8>)],
) -> String {
    let mut row_digests: Vec<[u8; 32]> = rows
        .iter()
        .map(|r| {
            let mut h = blake3::Hasher::new();
            h.update(format!("{:?}", r.scope).as_bytes());
            h.update(&r.root_db_id.to_be_bytes());
            h.update(&r.table_oid.to_be_bytes());
            h.update(&r.target_pk);
            hash_values_bit_exact(&r.values, &mut h);
            *h.finalize().as_bytes()
        })
        .collect();
    row_digests.sort();

    let mut marker_digests: Vec<[u8; 32]> = markers
        .iter()
        .map(|m| {
            let mut h = blake3::Hasher::new();
            h.update(format!("{:?}", m.scope).as_bytes());
            h.update(&m.root_db_id.to_be_bytes());
            h.update(&m.table_oid.to_be_bytes());
            h.update(&m.target_pk);
            h.update(&[u8::from(m.absent)]);
            *h.finalize().as_bytes()
        })
        .collect();
    marker_digests.sort();

    let mut seq_sorted: Vec<&(Vec<u8>, Vec<u8>)> = sequences.iter().collect();
    seq_sorted.sort();

    let mut total = blake3::Hasher::new();
    total.update(&(row_digests.len() as u64).to_be_bytes());
    for d in &row_digests {
        total.update(d);
    }
    total.update(&(marker_digests.len() as u64).to_be_bytes());
    for d in &marker_digests {
        total.update(d);
    }
    total.update(&(seq_sorted.len() as u64).to_be_bytes());
    for (k, v) in seq_sorted {
        total.update(&(k.len() as u32).to_be_bytes());
        total.update(k);
        total.update(&(v.len() as u32).to_be_bytes());
        total.update(v);
    }
    total.finalize().to_hex().to_string()
}
