//! Single-owner B-tree index derivation, bidirectional correspondence verification,
//! uniqueness enforcement, and overlay/history index resolution.

use super::{
    CatalogPin, ExitCode, IndexEntryKind, InspectionMode, MaintenanceError, ObjectCounts,
    PlannedIndexEntry, PlannedRow, ScopeKind, hex_bytes,
    provenance::{PkCandidates, encoded_key_has_vector_zero, resolve_marker_pk},
    scan::{RawIndexEntry, RawOverlayValue, ScratchTracker},
};
use crate::{
    catalog::{IndexMeta, IndexMethod, TableMeta},
    storage::keys::{RDB_NS_PREFIX, encode_legacy_key_with_values, encode_target_key_with_values},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct IndexPlanResult {
    pub(super) index_entries: Vec<PlannedIndexEntry>,
    pub(super) vector_indexes_to_rebuild: BTreeSet<(u32, u32)>,
}

struct DerivedIndexKey {
    index_name: String,
    table_name: String,
    legacy_key: Vec<u8>,
    target_key: Vec<u8>,
}

fn resolve_index_cols(
    tbl: &TableMeta,
    ix: &IndexMeta,
) -> Result<Option<Vec<usize>>, MaintenanceError> {
    let mut out = Vec::with_capacity(ix.columns.len());
    for cname in &ix.columns {
        match tbl.column_index(cname) {
            Some(idx) => out.push(idx),
            None => return Ok(None),
        }
    }
    Ok(Some(out))
}

/// Single canonical owner for deriving `(legacy_key, target_key)` B-tree index entries
/// for a hydrated row in its scope.
fn derive_row_index_entries(
    r: &PlannedRow,
    catalog_pin: &CatalogPin,
    require_table: bool,
) -> Result<Vec<DerivedIndexKey>, MaintenanceError> {
    let Some(tbl) = catalog_pin.resolve_table(r.root_db_id, r.table_oid, r.scope.branch_id())
    else {
        if require_table {
            return Err(MaintenanceError::new(
                ExitCode::SourceUnsafe,
                "missing table during index check",
            ));
        }
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for ix in catalog_pin.resolve_indexes(r.root_db_id, r.table_oid, r.scope.branch_id()) {
        if ix.method != IndexMethod::BTree {
            continue;
        }
        let Some(col_indices) = resolve_index_cols(tbl, ix)? else {
            if require_table {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("index \"{}\" references missing column", ix.name),
                ));
            }
            continue;
        };
        if ix.unique && col_indices.iter().any(|&i| r.values[i].is_null()) {
            continue;
        }
        let legacy_key = encode_legacy_key_with_values(
            b'i',
            r.root_db_id,
            r.table_oid,
            Some(ix.index_oid),
            col_indices.iter().map(|&i| &r.values[i]),
            (!ix.unique).then_some(r.old_pk.as_slice()),
        );
        let target_key = encode_target_key_with_values(
            b'i',
            r.root_db_id,
            r.table_oid,
            Some(ix.index_oid),
            col_indices.iter().map(|&i| &r.values[i]),
            (!ix.unique).then_some(r.target_pk.as_slice()),
        );
        out.push(DerivedIndexKey {
            index_name: ix.name.clone(),
            table_name: tbl.name.clone(),
            legacy_key,
            target_key,
        });
    }
    Ok(out)
}

type ScopeLiveIndexMap = BTreeMap<ScopeKind, BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>>;

#[derive(Default)]
struct IndexPlanState {
    saw_legacy: bool,
    saw_target: bool,
    entries: Vec<PlannedIndexEntry>,
}

fn check_main_indexes(
    rows: &[PlannedRow],
    main_raw_idx: Option<&BTreeMap<Vec<u8>, RawIndexEntry>>,
    catalog_pin: &CatalogPin,
    mode: InspectionMode,
    counts: &mut ObjectCounts,
    state: &mut IndexPlanState,
) -> Result<(), MaintenanceError> {
    let mut matched_main_idx_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_main_target_idx_keys: BTreeSet<Vec<u8>> = BTreeSet::new();

    for r in rows.iter().filter(|r| r.scope == ScopeKind::Main) {
        for d in derive_row_index_entries(r, catalog_pin, true)? {
            if !seen_main_target_idx_keys.insert(d.target_key.clone()) {
                return Err(MaintenanceError::new(
                    ExitCode::CollisionOrAmbiguous,
                    format!(
                        "unique index collision after target encoding on index \"{}\" (table \"{}\")",
                        d.index_name, d.table_name
                    ),
                ));
            }
            let (expected_source_key, alt_key, expected_stored_pk) = match mode {
                InspectionMode::SourceLegacy => (&d.legacy_key, &d.target_key, &r.old_pk),
                InspectionMode::CertifiedTarget => (&d.target_key, &d.legacy_key, &r.target_pk),
            };
            let Some(RawIndexEntry {
                payload: RawOverlayValue::Live(stored_pk),
                ..
            }) = main_raw_idx.and_then(|m| m.get(expected_source_key))
            else {
                if d.legacy_key != d.target_key
                    && main_raw_idx.and_then(|m| m.get(alt_key)).is_some()
                {
                    return Err(MaintenanceError::new(
                        ExitCode::MixedState,
                        format!(
                            "index \"{}\" contains entries from the wrong signed-zero encoding",
                            d.index_name
                        ),
                    ));
                }
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!(
                        "stale index \"{}\": missing expected entry for row in table \"{}\"",
                        d.index_name, d.table_name
                    ),
                ));
            };
            if stored_pk != expected_stored_pk {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!(
                        "stale index \"{}\": entry PK value disagrees with row key",
                        d.index_name
                    ),
                ));
            }
            matched_main_idx_keys.insert(expected_source_key.clone());
            if d.legacy_key != d.target_key {
                match mode {
                    InspectionMode::SourceLegacy => {
                        state.saw_legacy = true;
                        counts.index_entries_to_rewrite =
                            counts.index_entries_to_rewrite.saturating_add(1);
                    }
                    InspectionMode::CertifiedTarget => state.saw_target = true,
                }
            }
            state.entries.push(PlannedIndexEntry {
                scope: ScopeKind::Main,
                old_key: expected_source_key.clone(),
                target_key: d.target_key,
                target_pk: r.target_pk.clone(),
                kind: IndexEntryKind::Live,
            });
        }
    }
    if let Some(m) = main_raw_idx {
        for orphan in m.keys() {
            if !matched_main_idx_keys.contains(orphan) {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!(
                        "stale index: orphan main index entry 0x{}",
                        hex_bytes(&orphan[..orphan.len().min(24)])
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn resolve_index_key_without_guessing(
    old_key: &[u8],
    candidates: &BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
) -> Result<Vec<u8>, MaintenanceError> {
    let base = RDB_NS_PREFIX.len() + 1 + 12;
    let payload = old_key.get(base..).ok_or_else(|| {
        MaintenanceError::new(ExitCode::SourceUnsafe, "truncated index key payload")
    })?;
    if !encoded_key_has_vector_zero(payload)? {
        return Ok(old_key.to_vec());
    }
    let Some(set) = candidates.get(old_key) else {
        return Err(MaintenanceError::new(
            ExitCode::CollisionOrAmbiguous,
            "ambiguous signed-zero index marker: no live tuple proves zero sign",
        ));
    };
    if set.len() != 1 {
        return Err(MaintenanceError::new(
            ExitCode::CollisionOrAmbiguous,
            format!(
                "ambiguous signed-zero index marker: {} conflicting candidates",
                set.len()
            ),
        ));
    }
    Ok(set.iter().next().cloned().unwrap_or_default())
}

/// Verify Main and non-Main B-tree indexes against hydrated rows and identify dependent
/// vector indexes that must be rebuilt.
pub(super) struct IndexPlanInput<'a> {
    pub(super) rows: &'a [PlannedRow],
    pub(super) raw_indexes: Vec<RawIndexEntry>,
    pub(super) moved_tables: &'a BTreeSet<(u32, u32)>,
    pub(super) vector_index_keys: &'a BTreeSet<(u32, u32)>,
    pub(super) catalog_pin: &'a CatalogPin,
    pub(super) mode: InspectionMode,
}

pub(super) fn verify_and_plan_indexes(
    input: IndexPlanInput<'_>,
    counts: &mut ObjectCounts,
    scratch: &mut ScratchTracker,
) -> Result<IndexPlanResult, MaintenanceError> {
    let IndexPlanInput {
        rows,
        raw_indexes,
        moved_tables,
        vector_index_keys,
        catalog_pin,
        mode,
    } = input;
    let mut raw_idx_by_scope: BTreeMap<ScopeKind, BTreeMap<Vec<u8>, RawIndexEntry>> =
        BTreeMap::new();
    for entry in raw_indexes {
        counts.index_entries_scanned = counts.index_entries_scanned.saturating_add(1);
        raw_idx_by_scope
            .entry(entry.scope.clone())
            .or_default()
            .insert(entry.full_user_key.clone(), entry);
    }

    let mut state = IndexPlanState::default();
    check_main_indexes(
        rows,
        raw_idx_by_scope.get(&ScopeKind::Main),
        catalog_pin,
        mode,
        counts,
        &mut state,
    )?;

    // Single pass deriving both per-scope live index mappings and global fallback candidates.
    let mut per_scope_live: ScopeLiveIndexMap = BTreeMap::new();
    let mut global_idx_key_candidates: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut global_idx_val_candidates: PkCandidates = BTreeMap::new();
    for r in rows {
        let src_pk = match mode {
            InspectionMode::SourceLegacy => &r.old_pk,
            InspectionMode::CertifiedTarget => &r.target_pk,
        };
        for d in derive_row_index_entries(r, catalog_pin, false)? {
            scratch.add((d.legacy_key.len() + d.target_key.len()) as u64);
            global_idx_key_candidates
                .entry(d.legacy_key.clone())
                .or_default()
                .insert(d.target_key.clone());
            global_idx_key_candidates
                .entry(d.target_key.clone())
                .or_default()
                .insert(d.target_key.clone());
            global_idx_val_candidates
                .entry((r.root_db_id, r.table_oid, src_pk.clone()))
                .or_default()
                .insert(r.target_pk.clone());
            if r.scope != ScopeKind::Main {
                let src_k = match mode {
                    InspectionMode::SourceLegacy => d.legacy_key,
                    InspectionMode::CertifiedTarget => d.target_key.clone(),
                };
                per_scope_live
                    .entry(r.scope.clone())
                    .or_default()
                    .insert(src_k, (d.target_key, r.target_pk.clone()));
            }
        }
    }

    for (scope, entries) in raw_idx_by_scope {
        if scope == ScopeKind::Main {
            continue;
        }
        let scope_live = per_scope_live.get(&scope);
        for (old_key, entry) in entries {
            let (kind, target_key, target_pk) = match entry.payload {
                RawOverlayValue::Live(stored_pk) => {
                    let (tk, tpk) = if let Some(pair) = scope_live.and_then(|m| m.get(&old_key)) {
                        pair.clone()
                    } else {
                        let tk = resolve_index_key_without_guessing(
                            &old_key,
                            &global_idx_key_candidates,
                        )?;
                        let tpk = resolve_marker_pk(
                            &stored_pk,
                            entry.root_db_id,
                            entry.table_oid,
                            &global_idx_val_candidates,
                        )?;
                        (tk, tpk)
                    };
                    (IndexEntryKind::Live, tk, tpk)
                }
                RawOverlayValue::Tombstone => (
                    IndexEntryKind::Tombstone,
                    resolve_index_key_without_guessing(&old_key, &global_idx_key_candidates)?,
                    Vec::new(),
                ),
                RawOverlayValue::Absent => (
                    IndexEntryKind::Absent,
                    resolve_index_key_without_guessing(&old_key, &global_idx_key_candidates)?,
                    Vec::new(),
                ),
            };
            if old_key != target_key {
                match mode {
                    InspectionMode::SourceLegacy => {
                        state.saw_legacy = true;
                        counts.index_entries_to_rewrite =
                            counts.index_entries_to_rewrite.saturating_add(1);
                    }
                    InspectionMode::CertifiedTarget => state.saw_target = true,
                }
            }
            state.entries.push(PlannedIndexEntry {
                scope: scope.clone(),
                old_key,
                target_key,
                target_pk,
                kind,
            });
        }
    }

    if state.saw_legacy && state.saw_target {
        return Err(MaintenanceError::new(
            ExitCode::MixedState,
            "source store contains mixed legacy and target-encoded index keys",
        ));
    }

    let vec_catalog = catalog_pin.vector_index_map();
    let mut vector_indexes_to_rebuild = BTreeSet::new();
    for &(db_id, index_oid) in vector_index_keys {
        if let Some(ix) = vec_catalog.get(&(db_id, index_oid)) {
            let root = catalog_pin.root_of(db_id).unwrap_or(db_id);
            if mode == InspectionMode::SourceLegacy && moved_tables.contains(&(root, ix.table_oid))
            {
                vector_indexes_to_rebuild.insert((db_id, index_oid));
            }
        }
    }

    Ok(IndexPlanResult {
        index_entries: state.entries,
        vector_indexes_to_rebuild,
    })
}
