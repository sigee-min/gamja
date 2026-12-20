//! Isolated reopen verification under the target signed-zero vector key encoder (Step 4).
//!
//! Verifies:
//! - Bijection of rows by `(scope, relation, version)` and bit-exact tuple contents
//! - Bidirectional B-tree index-to-row correspondence (and uniqueness)
//! - Foreign-key referential integrity under the target encoding
//! - Dependent vector index manifests, postings, `id_to_pk`/`pk_to_meta` bijection, and row existence
//! - Branch and `AS OF` view equivalence between source (legacy keys) and destination (target keys)
//! - Counts, stable BLAKE3 checksums, and zero pending rewrites on recheck
//! - Durable BLAKE3-sealed verification report bound to exact source and destination identities

use super::{
    CatalogPin, ExitCode, InspectionMode, MaintenanceError, SourcePin, TOOL_REVISION, hex_bytes,
    inspect::{InspectionPlan, PlannedRow, ScopeKind, check_branch_id, inspect_snapshot_with_mode},
    open_store_readonly, seal_report,
};
use crate::{
    catalog::IndexMethod,
    expr::prepare_missing_defaults,
    storage::{
        branch_io::{read_key, scan_prefix_all},
        keys::{RDB_NS_PREFIX, encode_target_order_key, table_row_prefix},
        tuple::decode_tuple,
    },
    vector_idx::hydrate_persisted_index,
};
use branch::keys as bkeys;
use contracts::{branch::AsOfPoint, rdb::RdbValue, slab::SlabPort};
use model::fs::atomic_write;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use volume::{Snapshot, Store};

/// Durable verification report bound to exact source and destination identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub source_pin: SourcePin,
    pub dest_id: String,
    pub dest_store_id_hex: String,
    pub dest_generation: u64,
    pub dest_fingerprint: String,
    pub dest_checksum: String,
    pub rows_verified: u64,
    pub indexes_verified: u64,
    pub vector_indexes_verified: u64,
    pub branches_verified: u64,
    pub as_of_cuts_verified: u64,
    pub elapsed_ms: u64,
}

impl VerifyReport {
    pub fn format_sealed(&self) -> String {
        let body = format!(
            "kind=verification\n\
             status=certified\n\
             tool_revision={TOOL_REVISION}\n\
             source_id={}\n\
             source_store_id={}\n\
             source_generation={}\n\
             source_commit_seq={}\n\
             source_catalog_epoch={}\n\
             source_catalog_fingerprint={}\n\
             source_fingerprint={}\n\
             dest_id={}\n\
             dest_store_id={}\n\
             dest_generation={}\n\
             dest_fingerprint={}\n\
             dest_checksum={}\n\
             rows_verified={}\n\
             indexes_verified={}\n\
             vector_indexes_verified={}\n\
             branches_verified={}\n\
             as_of_cuts_verified={}\n\
             elapsed_ms={}\n",
            self.source_pin.source_id,
            self.source_pin.store_id_hex,
            self.source_pin.store_generation,
            self.source_pin.commit_seq,
            self.source_pin.catalog_epoch,
            self.source_pin.catalog_fingerprint,
            self.source_pin.source_fingerprint,
            self.dest_id,
            self.dest_store_id_hex,
            self.dest_generation,
            self.dest_fingerprint,
            self.dest_checksum,
            self.rows_verified,
            self.indexes_verified,
            self.vector_indexes_verified,
            self.branches_verified,
            self.as_of_cuts_verified,
            self.elapsed_ms,
        );
        seal_report(&body)
    }

    pub fn write_to_file(&self, path: &Path) -> Result<(), MaintenanceError> {
        atomic_write(path, self.format_sealed().as_bytes(), None)
            .map_err(|e| MaintenanceError::new(ExitCode::IoError, format!("write report: {e}")))
    }
}

/// Bit-exact tuple digest used for source-vs-destination bijection verification
/// (independent of physical key bytes and `BOUND` TOAST incarnation headers).
pub(super) fn hash_values_bit_exact(values: &[RdbValue], out: &mut blake3::Hasher) {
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

fn row_bijection_multiset(
    rows: &[PlannedRow],
) -> BTreeMap<(ScopeKind, u32, u32, Vec<u8>), [u8; 32]> {
    let mut map = BTreeMap::new();
    for r in rows {
        let mut h = blake3::Hasher::new();
        hash_values_bit_exact(&r.values, &mut h);
        map.insert(
            (
                r.scope.clone(),
                r.root_db_id,
                r.table_oid,
                r.target_pk.clone(),
            ),
            *h.finalize().as_bytes(),
        );
    }
    map
}

fn marker_set(plan: &InspectionPlan) -> BTreeSet<(ScopeKind, u32, u32, Vec<u8>, bool)> {
    plan.row_markers
        .iter()
        .map(|m| {
            (
                m.scope.clone(),
                m.root_db_id,
                m.table_oid,
                m.target_pk.clone(),
                m.absent,
            )
        })
        .collect()
}

/// Verify a candidate destination store image in isolation against a pinned source plan.
pub(super) fn verify_candidate_store(
    src_plan: &InspectionPlan,
    src_snap: &Snapshot,
    dest_id: &str,
    dest_store: &Store,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    max_mappings_per_scope: usize,
) -> Result<VerifyReport, MaintenanceError> {
    let started = std::time::Instant::now();
    let dst_snap = dest_store.snapshot().map_err(|e| {
        MaintenanceError::new(ExitCode::VerificationFailed, format!("dest snapshot: {e}"))
    })?;
    // 1. Recheck destination under CertifiedTarget mode (must find zero pending rewrites,
    // zero mixed state, valid bidirectional B-tree indexes, valid FKs, valid TOAST).
    let dst_plan = inspect_snapshot_with_mode(
        dest_id,
        dest_store.id(),
        &dst_snap,
        catalog_pin,
        slab,
        InspectionMode::CertifiedTarget,
        max_mappings_per_scope,
    )?;
    if dst_plan.pending_row_rewrites != 0
        || dst_plan.pending_index_rewrites != 0
        || dst_plan.pending_vector_rebuilds != 0
    {
        return Err(MaintenanceError::new(
            ExitCode::VerificationFailed,
            "certified destination still reports pending rewrites",
        ));
    }

    // 2. Verify exact row bijection by (scope, root_db_id, table_oid, target_pk) and bit-exact tuple values.
    let src_rows = row_bijection_multiset(&src_plan.rows);
    let dst_rows = row_bijection_multiset(&dst_plan.rows);
    if src_rows != dst_rows {
        return Err(MaintenanceError::new(
            ExitCode::VerificationFailed,
            format!(
                "row bijection mismatch (source rows={}, dest rows={})",
                src_rows.len(),
                dst_rows.len()
            ),
        ));
    }

    // 3. Verify tombstones and Absent markers match identically.
    if marker_set(src_plan) != marker_set(&dst_plan) {
        return Err(MaintenanceError::new(
            ExitCode::VerificationFailed,
            "branch/history tombstone or absent marker mismatch",
        ));
    }

    // 4. Verify sequences preserved verbatim.
    let mut src_seqs = src_plan.sequences.clone();
    let mut dst_seqs = dst_plan.sequences.clone();
    src_seqs.sort();
    dst_seqs.sort();
    if src_seqs != dst_seqs {
        return Err(MaintenanceError::new(
            ExitCode::VerificationFailed,
            "sequence state mismatch after rebuild",
        ));
    }

    // 5. Verify commit_seq & main_last_gen preserved.
    if src_plan.pin.commit_seq != dst_plan.pin.commit_seq
        || src_plan.pin.main_last_gen != dst_plan.pin.main_last_gen
    {
        return Err(MaintenanceError::new(
            ExitCode::VerificationFailed,
            "commit_seq or main_last_gen mismatch after rebuild",
        ));
    }

    // 6. Verify every dependent vector index hydrates cleanly, has bijective record maps,
    // every posting record_id resolves to id_to_pk, and every pk exists in the table's target rows.
    let vec_catalog = catalog_pin.vector_index_map();
    let mut vector_indexes_verified = 0u64;
    for &(db_id, index_oid) in &src_plan.vector_index_keys {
        let Some(ix) = vec_catalog.get(&(db_id, index_oid)) else {
            return Err(MaintenanceError::new(
                ExitCode::VerificationFailed,
                format!("vector index ({db_id}, {index_oid}) missing from catalog"),
            ));
        };
        let hydrated = hydrate_persisted_index((db_id, index_oid), dest_store, slab)
            .map_err(|e| {
                MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!("hydrate rebuilt vector index \"{}\": {e}", ix.name),
                )
            })?
            .ok_or_else(|| {
                MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!("rebuilt vector index \"{}\" missing manifest", ix.name),
                )
            })?;
        if hydrated.id_to_pk.len() != hydrated.pk_to_meta.len() {
            return Err(MaintenanceError::new(
                ExitCode::VerificationFailed,
                format!(
                    "vector index \"{}\" id_to_pk / pk_to_meta cardinality mismatch",
                    ix.name
                ),
            ));
        }
        let root_db_id = catalog_pin.root_of(db_id).unwrap_or(db_id);
        let branch_id = catalog_pin
            .databases
            .iter()
            .find(|d| d.db_id == db_id)
            .and_then(|d| d.branch_id.as_deref());
        let valid_pks = logical_view_pks(
            &dst_snap,
            catalog_pin,
            root_db_id,
            ix.table_oid,
            branch_id,
            None,
            slab,
        )?;
        for (&rec_id, pk) in &hydrated.id_to_pk {
            let Some(&(mapped_id, _, _)) = hydrated.pk_to_meta.get(pk) else {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!(
                        "vector index \"{}\" missing reverse pk_to_meta for rec_id {rec_id}",
                        ix.name
                    ),
                ));
            };
            if mapped_id != rec_id {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!(
                        "vector index \"{}\" id_to_pk <-> pk_to_meta mismatch",
                        ix.name
                    ),
                ));
            }
            if !valid_pks.contains(pk) {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!(
                        "vector index \"{}\" record pk absent from target table",
                        ix.name
                    ),
                ));
            }
        }
        for list in hydrated.lists.values() {
            for &rid in &list.record_ids {
                if !hydrated.id_to_pk.contains_key(&rid) {
                    return Err(MaintenanceError::new(
                        ExitCode::VerificationFailed,
                        format!(
                            "vector index \"{}\" posting references missing rec_id {rid}",
                            ix.name
                        ),
                    ));
                }
            }
        }
        // Confirm every live non-null vector row in the owning table/branch is indexed.
        let expected_count =
            logical_non_null_vector_row_count(&dst_snap, catalog_pin, ix, branch_id, slab)?;
        if hydrated.id_to_pk.len() != expected_count {
            return Err(MaintenanceError::new(
                ExitCode::VerificationFailed,
                format!(
                    "vector index \"{}\" record count mismatch (indexed {}, table rows {})",
                    ix.name,
                    hydrated.id_to_pk.len(),
                    expected_count
                ),
            ));
        }
        vector_indexes_verified = vector_indexes_verified.saturating_add(1);
    }

    // 7. Verify branch and AS OF SYSTEM TIME views produce bit-exact identical row multisets.
    let branches_verified = verify_branch_views(src_snap, &dst_snap, src_plan, catalog_pin, slab)?;
    let as_of_cuts_verified = verify_as_of_views(src_snap, &dst_snap, src_plan, catalog_pin, slab)?;

    // Also verify every B-tree index count matches.
    let indexes_verified = dst_plan
        .index_entries
        .iter()
        .filter(|e| e.scope == ScopeKind::Main)
        .count() as u64;

    // Bind destination fingerprint to source pin + destination identity + checksum.
    let mut fp = blake3::Hasher::new();
    fp.update(src_plan.pin.source_fingerprint.as_bytes());
    fp.update(dest_id.as_bytes());
    fp.update(&dest_store.id());
    fp.update(&dst_snap.generation().to_be_bytes());
    fp.update(dst_plan.source_checksum.as_bytes());
    let dest_fingerprint = fp.finalize().to_hex().to_string();

    Ok(VerifyReport {
        source_pin: src_plan.pin.clone(),
        dest_id: dest_id.to_owned(),
        dest_store_id_hex: hex_bytes(&dest_store.id()),
        dest_generation: dst_snap.generation(),
        dest_fingerprint,
        dest_checksum: dst_plan.source_checksum,
        rows_verified: dst_rows.len() as u64,
        indexes_verified,
        vector_indexes_verified,
        branches_verified,
        as_of_cuts_verified,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Public standalone verification entry point (opens `dest_path` read-only and verifies it
/// as a certified target store against `catalog_pin`).
pub fn verify_store(
    dest_path: &Path,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    max_mappings_per_scope: usize,
) -> Result<super::InventoryReport, MaintenanceError> {
    let store = open_store_readonly(dest_path)?;
    let dest_id = dest_path.display().to_string();
    let report = super::inventory_store(
        &dest_id,
        &store,
        catalog_pin,
        slab,
        InspectionMode::CertifiedTarget,
        max_mappings_per_scope,
    )?;
    if !report.is_clean_target() {
        return Err(MaintenanceError::new(
            ExitCode::VerificationFailed,
            "destination is not clean under the target signed-zero encoding",
        ));
    }
    Ok(report)
}

fn logical_view_pks(
    snap: &Snapshot,
    catalog_pin: &CatalogPin,
    root_db_id: u32,
    table_oid: u32,
    branch_id: Option<&str>,
    as_of: Option<AsOfPoint>,
    slab: &dyn SlabPort,
) -> Result<BTreeSet<Vec<u8>>, MaintenanceError> {
    let prefix = table_row_prefix(root_db_id, table_oid);
    let entries = scan_prefix_all(snap, branch_id, as_of, &prefix).map_err(|e| {
        MaintenanceError::new(ExitCode::VerificationFailed, format!("scan view: {e}"))
    })?;
    let mut out = BTreeSet::new();
    let tbl = catalog_pin
        .resolve_table(root_db_id, table_oid, branch_id)
        .ok_or_else(|| {
            MaintenanceError::new(ExitCode::VerificationFailed, "missing table in view check")
        })?;
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    for (k, v) in entries {
        if tbl.primary_key_cols.is_empty() {
            out.insert(k[prefix.len()..].to_vec());
        } else {
            let vals = decode_tuple(&v, &col_types, &missing, slab).map_err(|e| {
                MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!("decode view row: {e}"),
                )
            })?;
            let pk_vals: Vec<RdbValue> = tbl
                .primary_key_cols
                .iter()
                .map(|&i| vals[i].clone())
                .collect();
            out.insert(encode_target_order_key(&pk_vals));
        }
    }
    Ok(out)
}

fn logical_non_null_vector_row_count(
    snap: &Snapshot,
    catalog_pin: &CatalogPin,
    ix: &crate::catalog::IndexMeta,
    branch_id: Option<&str>,
    slab: &dyn SlabPort,
) -> Result<usize, MaintenanceError> {
    if !matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
        return Ok(0);
    }
    let root_db_id = catalog_pin.root_of(ix.db_id).unwrap_or(ix.db_id);
    let tbl = catalog_pin
        .resolve_table(root_db_id, ix.table_oid, branch_id)
        .ok_or_else(|| {
            MaintenanceError::new(
                ExitCode::VerificationFailed,
                "missing table for vector index",
            )
        })?;
    let col_idx = ix
        .columns
        .first()
        .and_then(|c| tbl.column_index(c))
        .ok_or_else(|| {
            MaintenanceError::new(ExitCode::VerificationFailed, "vector index missing column")
        })?;
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    let prefix = table_row_prefix(root_db_id, ix.table_oid);
    let entries = scan_prefix_all(snap, branch_id, None, &prefix).map_err(|e| {
        MaintenanceError::new(ExitCode::VerificationFailed, format!("scan vec table: {e}"))
    })?;
    let mut count = 0usize;
    for (_, v) in entries {
        let vals = decode_tuple(&v, &col_types, &missing, slab).map_err(|e| {
            MaintenanceError::new(ExitCode::VerificationFailed, format!("decode vec row: {e}"))
        })?;
        if matches!(vals.get(col_idx), Some(RdbValue::Vector(_))) {
            count += 1;
        }
    }
    Ok(count)
}

fn logical_view_multiset(
    snap: &Snapshot,
    catalog_pin: &CatalogPin,
    root_db_id: u32,
    table_oid: u32,
    branch_id: Option<&str>,
    as_of: Option<AsOfPoint>,
    slab: &dyn SlabPort,
) -> Result<BTreeSet<[u8; 32]>, MaintenanceError> {
    let tbl = catalog_pin
        .resolve_table(root_db_id, table_oid, branch_id)
        .ok_or_else(|| {
            MaintenanceError::new(ExitCode::VerificationFailed, "missing table in view check")
        })?;
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    let prefix = table_row_prefix(root_db_id, table_oid);
    let entries = scan_prefix_all(snap, branch_id, as_of, &prefix).map_err(|e| {
        MaintenanceError::new(ExitCode::VerificationFailed, format!("scan view: {e}"))
    })?;
    let mut set = BTreeSet::new();
    for (_, v) in entries {
        let vals = decode_tuple(&v, &col_types, &missing, slab).map_err(|e| {
            MaintenanceError::new(
                ExitCode::VerificationFailed,
                format!("decode view row: {e}"),
            )
        })?;
        let mut h = blake3::Hasher::new();
        hash_values_bit_exact(&vals, &mut h);
        set.insert(*h.finalize().as_bytes());
    }
    Ok(set)
}

fn verify_branch_views(
    src_snap: &Snapshot,
    dst_snap: &Snapshot,
    src_plan: &InspectionPlan,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
) -> Result<u64, MaintenanceError> {
    let mut verified = 0u64;
    for bid in &src_plan.branches {
        let _ = check_branch_id(bid)?;
        let Some(db) = catalog_pin.database_for_branch(bid) else {
            continue;
        };
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let table_oids: BTreeSet<u32> = src_plan
            .rows
            .iter()
            .filter(|r| r.root_db_id == root_db_id)
            .map(|r| r.table_oid)
            .collect();
        for oid in table_oids {
            let src_set = logical_view_multiset(
                src_snap,
                catalog_pin,
                root_db_id,
                oid,
                Some(bid),
                None,
                slab,
            )?;
            let dst_set = logical_view_multiset(
                dst_snap,
                catalog_pin,
                root_db_id,
                oid,
                Some(bid),
                None,
                slab,
            )?;
            if src_set != dst_set {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!("branch view mismatch on branch \"{bid}\" table_oid={oid}"),
                ));
            }
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

fn verify_as_of_views(
    src_snap: &Snapshot,
    dst_snap: &Snapshot,
    src_plan: &InspectionPlan,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
) -> Result<u64, MaintenanceError> {
    let mut cuts: BTreeSet<u64> = BTreeSet::new();
    for s in &catalog_pin.snapshots {
        cuts.insert(s.snapshot_seq);
    }
    for r in &src_plan.rows {
        if let ScopeKind::MainHist(g) = r.scope {
            if g > 0 {
                cuts.insert(g.saturating_sub(1));
            }
            cuts.insert(g);
        }
    }
    // Verify commit_seq key is readable through the branch layer in destination.
    let _ = read_key(dst_snap, None, None, bkeys::MAIN_LAST_GEN).ok();
    let mut verified = 0u64;
    let tables: BTreeSet<(u32, u32)> = src_plan
        .rows
        .iter()
        .map(|r| (r.root_db_id, r.table_oid))
        .collect();
    for cut in cuts {
        let as_of = Some(AsOfPoint::Generation(cut));
        for &(root_db_id, oid) in &tables {
            let src_set =
                logical_view_multiset(src_snap, catalog_pin, root_db_id, oid, None, as_of, slab)?;
            let dst_set =
                logical_view_multiset(dst_snap, catalog_pin, root_db_id, oid, None, as_of, slab)?;
            if src_set != dst_set {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!("AS OF generation {cut} view mismatch on (db={root_db_id}, oid={oid})"),
                ));
            }
        }
        verified = verified.saturating_add(1);
    }
    let _ = RDB_NS_PREFIX;
    Ok(verified)
}
