//! Raw-bit `-0.0` detection, tuple hydration, provenance validation, bounded PK mapping,
//! and unambiguous tombstone/`Absent` marker resolution.

use super::{
    CatalogPin, ExitCode, InspectionMode, MaintenanceError, ObjectCounts, PlannedMarker,
    PlannedRow, ScopeKind,
    scan::{RawOverlayValue, RawRowEntry, ScratchTracker},
};
use crate::{
    expr::prepare_missing_defaults,
    storage::{
        keys::{encode_legacy_order_key, encode_target_order_key},
        tuple::{collect_toast_ptrs_raw, decode_tuple, toast},
    },
};
use contracts::{rdb::RdbValue, slab::SlabPort};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::maintenance::vector_key_rebuild) type PkCandidates =
    BTreeMap<(u32, u32, Vec<u8>), BTreeSet<Vec<u8>>>;

pub(super) struct ProvenanceResult {
    pub(super) rows: Vec<PlannedRow>,
    pub(super) row_markers: Vec<PlannedMarker>,
    pub(super) moved_tables: BTreeSet<(u32, u32)>,
}

/// Returns `true` iff `val` contains an `f32` `-0.0` (`0x8000_0000`) inside a `Vector`
/// component (including nested `Array`s). Never inspects `Float4` or `Float8`.
pub fn value_has_vector_neg_zero(val: &RdbValue) -> bool {
    match val {
        RdbValue::Vector(v) => v.iter().any(|x| x.to_bits() == 0x8000_0000u32),
        RdbValue::Array(elems) => elems.iter().any(value_has_vector_neg_zero),
        _ => false,
    }
}

/// Inspect canonical order-key bytes for any encoded `Vector` zero component
/// (either legacy `0x8000_0000_0000_0000` or target `0x7fff_ffff_ffff_ffff`),
/// descending into nested `Array` (`0x0A`) elements.
pub(super) fn encoded_key_has_vector_zero(bytes: &[u8]) -> Result<bool, MaintenanceError> {
    let mut cur = bytes;
    let mut found = false;
    while !cur.is_empty() {
        if scan_order_value_for_vector_zero(&mut cur, 0)? {
            found = true;
        }
    }
    Ok(found)
}

fn take_bytes<'a>(c: &mut &'a [u8], n: usize) -> Result<&'a [u8], MaintenanceError> {
    if c.len() < n {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            "truncated order key payload",
        ));
    }
    let (head, tail) = c.split_at(n);
    *c = tail;
    Ok(head)
}

fn scan_order_value_for_vector_zero(cur: &mut &[u8], depth: u8) -> Result<bool, MaintenanceError> {
    if depth > 8 {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            "order key nesting depth exceeded",
        ));
    }
    let (&tag, rest) = cur.split_first().ok_or_else(|| {
        MaintenanceError::new(ExitCode::SourceUnsafe, "truncated order key value tag")
    })?;
    *cur = rest;
    match tag {
        0x00 => Ok(false),
        0x01 => {
            take_bytes(cur, 1)?;
            Ok(false)
        }
        0x02 | 0x03 | 0x08 => {
            take_bytes(cur, 8)?;
            Ok(false)
        }
        0x04 => {
            crate::storage::key_format::consume_canonical_numeric_component(cur)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
            Ok(false)
        }
        0x05 | 0x06 => loop {
            let b = take_bytes(cur, 1)?[0];
            if b == 0x00 {
                let next = take_bytes(cur, 1)?[0];
                if next == 0x00 {
                    return Ok(false);
                }
                if next != 0xFF {
                    return Err(MaintenanceError::new(
                        ExitCode::SourceUnsafe,
                        "invalid escaped byte sequence in order key",
                    ));
                }
            }
        },
        0x07 => {
            take_bytes(cur, 16)?;
            Ok(false)
        }
        0x09 => {
            let dim = u32::from_be_bytes(take_bytes(cur, 4)?.try_into().map_err(|_| {
                MaintenanceError::new(ExitCode::SourceUnsafe, "bad vector dim bytes")
            })?) as usize;
            let mut has_zero = false;
            for _ in 0..dim {
                let raw = u64::from_be_bytes(take_bytes(cur, 8)?.try_into().map_err(|_| {
                    MaintenanceError::new(ExitCode::SourceUnsafe, "bad vector element bytes")
                })?);
                if raw == 0x8000_0000_0000_0000u64 || raw == 0x7fff_ffff_ffff_ffffu64 {
                    has_zero = true;
                }
            }
            Ok(has_zero)
        }
        0x0A => {
            let len = u32::from_be_bytes(take_bytes(cur, 4)?.try_into().map_err(|_| {
                MaintenanceError::new(ExitCode::SourceUnsafe, "bad array len bytes")
            })?) as usize;
            let mut has_zero = false;
            for _ in 0..len {
                if scan_order_value_for_vector_zero(cur, depth + 1)? {
                    has_zero = true;
                }
            }
            Ok(has_zero)
        }
        _ => Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            format!("unknown order key value tag 0x{tag:02x}"),
        )),
    }
}

pub(super) fn resolve_marker_pk(
    old_pk: &[u8],
    root_db_id: u32,
    table_oid: u32,
    candidates: &PkCandidates,
) -> Result<Vec<u8>, MaintenanceError> {
    if !encoded_key_has_vector_zero(old_pk)? {
        return Ok(old_pk.to_vec());
    }
    let Some(set) = candidates.get(&(root_db_id, table_oid, old_pk.to_vec())) else {
        return Err(MaintenanceError::new(
            ExitCode::CollisionOrAmbiguous,
            format!(
                "ambiguous signed-zero tombstone/marker on (db={root_db_id}, table={table_oid}): no live pre-image proves zero sign"
            ),
        ));
    };
    if set.len() != 1 {
        return Err(MaintenanceError::new(
            ExitCode::CollisionOrAmbiguous,
            format!(
                "ambiguous signed-zero tombstone/marker on (db={root_db_id}, table={table_oid}): {} conflicting zero-sign candidates",
                set.len()
            ),
        ));
    }
    Ok(set.iter().next().cloned().unwrap_or_default())
}

type ScopePkMaps = BTreeMap<(ScopeKind, u32, u32), BTreeMap<Vec<u8>, Vec<u8>>>;

#[derive(Default)]
struct ProvenanceFlags {
    saw_legacy: bool,
    saw_target: bool,
}

fn check_row_provenance(
    stored_pk: &[u8],
    old_pk: &[u8],
    target_pk: &[u8],
    tbl: &crate::catalog::TableMeta,
    mode: InspectionMode,
    flags: &mut ProvenanceFlags,
    counts: &mut ObjectCounts,
) -> Result<bool, MaintenanceError> {
    let mut moved = false;
    if old_pk == target_pk {
        if stored_pk != old_pk {
            return Err(MaintenanceError::new(
                ExitCode::SourceUnsafe,
                format!(
                    "source row key mismatch on {}.{} (table_oid={})",
                    tbl.schema_name, tbl.name, tbl.table_oid
                ),
            ));
        }
        counts.rows_unchanged = counts.rows_unchanged.saturating_add(1);
    } else if stored_pk == old_pk {
        flags.saw_legacy = true;
        counts.rows_to_rewrite = counts.rows_to_rewrite.saturating_add(1);
        moved = true;
    } else if stored_pk == target_pk {
        flags.saw_target = true;
        counts.rows_already_target = counts.rows_already_target.saturating_add(1);
    } else {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            format!(
                "source row key matches neither legacy nor target encoding on {}.{}",
                tbl.schema_name, tbl.name
            ),
        ));
    }
    if flags.saw_legacy && flags.saw_target {
        return Err(MaintenanceError::new(
            ExitCode::MixedState,
            "source store contains mixed legacy and target-encoded signed-zero vector keys",
        ));
    }
    if mode == InspectionMode::CertifiedTarget && flags.saw_legacy {
        return Err(MaintenanceError::new(
            ExitCode::MixedState,
            "certified target check found legacy signed-zero row keys",
        ));
    }
    if mode == InspectionMode::SourceLegacy && flags.saw_target {
        return Err(MaintenanceError::new(
            ExitCode::MixedState,
            "source legacy inventory found already-target-encoded signed-zero row keys",
        ));
    }
    Ok(moved)
}

/// Hydrate live rows, verify TOAST/provenance, build bounded old-to-new PK maps,
/// check collisions, and resolve tombstones/`Absent` markers without guessing.
pub(super) fn hydrate_and_plan_rows(
    raw_rows: Vec<RawRowEntry>,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    mode: InspectionMode,
    max_mappings_per_scope: usize,
    counts: &mut ObjectCounts,
    scratch: &mut ScratchTracker,
) -> Result<ProvenanceResult, MaintenanceError> {
    let mut rows = Vec::new();
    let mut pending_markers = Vec::new();
    let mut scope_pk_maps: ScopePkMaps = BTreeMap::new();
    let mut scope_target_pks: BTreeMap<(ScopeKind, u32, u32), BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut global_pk_candidates: PkCandidates = BTreeMap::new();
    let mut moved_tables: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut missing_defaults_cache: BTreeMap<(u32, u32, u64), Vec<RdbValue>> = BTreeMap::new();
    let mut flags = ProvenanceFlags::default();

    for entry in raw_rows {
        if matches!(
            entry.scope,
            ScopeKind::MainHist(_) | ScopeKind::BranchHist(_, _)
        ) {
            counts.history_entries = counts.history_entries.saturating_add(1);
        }
        let tbl = catalog_pin
            .resolve_table(entry.root_db_id, entry.table_oid, entry.scope.branch_id())
            .ok_or_else(|| {
                MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!(
                        "row references missing catalog table (root_db_id={}, table_oid={})",
                        entry.root_db_id, entry.table_oid
                    ),
                )
            })?;
        match entry.payload {
            RawOverlayValue::Tombstone => {
                counts.tombstones = counts.tombstones.saturating_add(1);
                pending_markers.push((
                    entry.scope,
                    entry.root_db_id,
                    entry.table_oid,
                    entry.stored_pk,
                    false,
                ));
            }
            RawOverlayValue::Absent => {
                pending_markers.push((
                    entry.scope,
                    entry.root_db_id,
                    entry.table_oid,
                    entry.stored_pk,
                    true,
                ));
            }
            RawOverlayValue::Live(raw_tuple) => {
                counts.rows_scanned = counts.rows_scanned.saturating_add(1);
                let refs = toast::references(&raw_tuple).map_err(|e| {
                    MaintenanceError::new(ExitCode::ToastError, format!("tuple TOAST check: {e}"))
                })?;
                let has_toast = !refs.ptrs.is_empty();
                let is_bound_toast = refs.incarnation.is_some() && has_toast;
                if has_toast {
                    counts.toast_rows = counts.toast_rows.saturating_add(1);
                }
                let _ptrs = collect_toast_ptrs_raw(&raw_tuple).map_err(|e| {
                    MaintenanceError::new(ExitCode::ToastError, format!("collect TOAST ptrs: {e}"))
                })?;
                let col_types = tbl.column_types();
                let missing = missing_defaults_cache
                    .entry((tbl.db_id, tbl.table_oid, tbl.schema_version))
                    .or_insert_with(|| prepare_missing_defaults(tbl));
                let values = decode_tuple(&raw_tuple, &col_types, missing, slab).map_err(|e| {
                    let code = if has_toast {
                        ExitCode::ToastError
                    } else {
                        ExitCode::SourceUnsafe
                    };
                    MaintenanceError::new(
                        code,
                        format!(
                            "hydrate tuple failed for {}.{} (oid {}): {e}",
                            tbl.schema_name, tbl.name, tbl.table_oid
                        ),
                    )
                })?;
                scratch.add((raw_tuple.len() + entry.stored_pk.len()) as u64);

                let (old_pk, target_pk) = if tbl.primary_key_cols.is_empty() {
                    if entry.stored_pk.len() != 9 || entry.stored_pk[0] != 0x02 {
                        return Err(MaintenanceError::new(
                            ExitCode::SourceUnsafe,
                            format!(
                                "rowid table {}.{} has malformed rowid key",
                                tbl.schema_name, tbl.name
                            ),
                        ));
                    }
                    (entry.stored_pk.clone(), entry.stored_pk.clone())
                } else {
                    let pk_vals: Vec<RdbValue> = tbl
                        .primary_key_cols
                        .iter()
                        .map(|&i| values[i].clone())
                        .collect();
                    (
                        encode_legacy_order_key(&pk_vals),
                        encode_target_order_key(&pk_vals),
                    )
                };

                if check_row_provenance(
                    &entry.stored_pk,
                    &old_pk,
                    &target_pk,
                    tbl,
                    mode,
                    &mut flags,
                    counts,
                )? {
                    moved_tables.insert((entry.root_db_id, entry.table_oid));
                }

                let scope_key = (entry.scope.clone(), entry.root_db_id, entry.table_oid);
                let map = scope_pk_maps.entry(scope_key.clone()).or_default();
                if map.len() >= max_mappings_per_scope && !map.contains_key(&entry.stored_pk) {
                    return Err(MaintenanceError::new(
                        ExitCode::CollisionOrAmbiguous,
                        format!(
                            "PK mapping bound ({max_mappings_per_scope}) exceeded for table {}.{}",
                            tbl.schema_name, tbl.name
                        ),
                    ));
                }
                if !scope_target_pks
                    .entry(scope_key)
                    .or_default()
                    .insert(target_pk.clone())
                {
                    return Err(MaintenanceError::new(
                        ExitCode::CollisionOrAmbiguous,
                        format!(
                            "PK collision detected after target encoding on {}.{}",
                            tbl.schema_name, tbl.name
                        ),
                    ));
                }
                scratch.add((entry.stored_pk.len() + target_pk.len()) as u64);
                map.insert(entry.stored_pk.clone(), target_pk.clone());
                global_pk_candidates
                    .entry((entry.root_db_id, entry.table_oid, entry.stored_pk))
                    .or_default()
                    .insert(target_pk.clone());

                rows.push(PlannedRow {
                    scope: entry.scope,
                    root_db_id: entry.root_db_id,
                    table_oid: entry.table_oid,
                    old_pk,
                    target_pk,
                    values,
                    raw_tuple,
                    is_bound_toast,
                });
            }
        }
    }

    let mut row_markers = Vec::with_capacity(pending_markers.len());
    for (scope, root_db_id, table_oid, old_pk, absent) in pending_markers {
        let target_pk = resolve_marker_pk(&old_pk, root_db_id, table_oid, &global_pk_candidates)?;
        row_markers.push(PlannedMarker {
            scope,
            root_db_id,
            table_oid,
            old_pk,
            target_pk,
            absent,
        });
    }

    Ok(ProvenanceResult {
        rows,
        row_markers,
        moved_tables,
    })
}
