//! Isolated reopen verification under the target signed-zero vector key encoder (Step 4).
//!
//! Verifies:
//! - Bijection of rows by `(scope, relation, version)` and bit-exact tuple contents
//! - Bidirectional B-tree index-to-row correspondence (and uniqueness)
//! - Foreign-key referential integrity under the target encoding
//! - `BOUND` TOAST canonical scoped owner keys and `Committed` ledger receipts
//! - Dependent vector index manifests, postings, `id_to_pk`/`pk_to_meta` bijection, and real
//!   `pk_hash64` values (encapsulated inside `crate::vector_idx`)
//! - Branch and `AS OF` view equivalence between source (legacy keys) and destination (target keys)
//! - Counts, stable BLAKE3 checksums, and zero pending rewrites on recheck
//! - Durable BLAKE3-sealed report separating verified staging evidence from publication status

mod views;

use super::{
    CatalogPin, ExitCode, InspectionMode, MaintenanceError, SourcePin, TOOL_REVISION, hex_bytes,
    inspect::{
        InspectionPlan, PlannedRow, ScopeKind, hash_values_bit_exact, inspect_snapshot_with_mode,
        scoped_toast_owner_key,
    },
    open_store_readonly,
    rebuild::{CrashPoint, RebuildConfig},
    seal_report,
    vector_rows::{VectorRowErrors, for_each_vector_row, resolve_vector_binding},
    write_exclusive_durable,
};
use crate::{
    storage::{
        keys::{RDB_NS_PREFIX, parse_sequence_key_tail, table_row_key},
        tuple::toast,
    },
    vector_idx::verify_persisted_vector_index,
};
use branch::{decode_ref, keys as bkeys};
use contracts::{
    branch::BranchStatus,
    slab::{
        SlabPort,
        acquisition::{self, AcquisitionState, Receipt},
    },
};
use model::ChunkId;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use views::{verify_as_of_views, verify_branch_views};
use volume::{Snapshot, Store};

/// Separates verified staging evidence from durable post-publication certification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationStatus {
    /// Staging image passed isolated verification; destination has not yet been published.
    StagingVerified,
    /// Destination image was durably published without replacement and parent dirs were synced.
    Published,
}

/// Durable verification report bound to exact source and destination identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub source_pin: SourcePin,
    pub dest_id: String,
    pub dest_store_id_hex: String,
    pub dest_generation: u64,
    pub dest_fingerprint: String,
    pub dest_checksum: String,
    pub publication_status: PublicationStatus,
    pub rows_verified: u64,
    pub indexes_verified: u64,
    pub vector_indexes_verified: u64,
    pub branches_verified: u64,
    pub as_of_cuts_verified: u64,
    pub elapsed_ms: u64,
}

impl VerifyReport {
    pub fn format_sealed(&self) -> String {
        let (status, publication) = match self.publication_status {
            PublicationStatus::StagingVerified => ("staging_verified", "pending"),
            PublicationStatus::Published => ("certified", "published"),
        };
        let body = format!(
            "kind=verification\n\
             status={status}\n\
             publication={publication}\n\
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

    /// Write this verification report exclusively and durably (never overwrites existing files).
    pub fn write_to_file(&self, path: &Path) -> Result<(), MaintenanceError> {
        write_exclusive_durable(path, self.format_sealed().as_bytes())
    }
}

fn fail(msg: impl Into<String>) -> MaintenanceError {
    MaintenanceError::new(ExitCode::VerificationFailed, msg)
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

fn verify_bound_toast_receipts(
    dst_snap: &Snapshot,
    dst_plan: &InspectionPlan,
    slab: &dyn SlabPort,
) -> Result<(), MaintenanceError> {
    let require_receipts = dst_plan.saw_acquisition_ledger || slab.pin_owner().is_some();
    for r in &dst_plan.rows {
        if !r.is_bound_toast {
            continue;
        }
        let user_key = table_row_key(r.root_db_id, r.table_oid, &r.target_pk);
        let owner_key = scoped_toast_owner_key(&r.scope, &user_key)?;
        let refs = toast::references(&r.raw_tuple)
            .map_err(|e| MaintenanceError::new(ExitCode::ToastError, format!("TOAST refs: {e}")))?;
        let Some(inc) = refs.incarnation else {
            continue;
        };
        if inc.owner != ChunkId::from_bytes(&owner_key) {
            return Err(fail(format!(
                "BOUND TOAST owner mismatch on {:?} (db={}, table={})",
                r.scope, r.root_db_id, r.table_oid
            )));
        }
        if !require_receipts {
            continue;
        }
        for extent in refs.bound() {
            let key = acquisition::key(extent.id);
            let receipt = dst_snap
                .get_with(&key, |raw| Receipt::decode(&key, raw))
                .map_err(|e| fail(format!("read receipt: {e}")))?;
            if !matches!(
                receipt,
                Some(Receipt(id, AcquisitionState::Committed(ptr, _)))
                    if id == extent.id && ptr == extent.ptr
            ) {
                return Err(fail(format!(
                    "BOUND TOAST missing Committed acquisition receipt on {:?} (db={}, table={})",
                    r.scope, r.root_db_id, r.table_oid
                )));
            }
        }
    }
    Ok(())
}

fn root_db_id_from_rdb_user_key(key: &[u8]) -> Option<u32> {
    let rest = key.strip_prefix(RDB_NS_PREFIX)?;
    let (&tag, tail) = rest.split_first()?;
    match tag {
        b'r' | b'i' => tail.first_chunk::<4>().copied().map(u32::from_be_bytes),
        b'q' => parse_sequence_key_tail(tail).map(|(root, _, _)| root),
        _ => None,
    }
}

fn proven_store_root_db_ids(
    plan: &InspectionPlan,
    catalog_pin: &CatalogPin,
) -> Result<BTreeSet<u32>, MaintenanceError> {
    let mut roots = BTreeSet::new();
    roots.extend(plan.rows.iter().map(|r| r.root_db_id));
    roots.extend(plan.row_markers.iter().map(|m| m.root_db_id));
    roots.extend(
        plan.index_entries
            .iter()
            .filter_map(|e| root_db_id_from_rdb_user_key(&e.target_key)),
    );
    roots.extend(
        plan.sequences
            .iter()
            .filter_map(|(k, _)| root_db_id_from_rdb_user_key(k)),
    );
    roots.extend(
        plan.hist_gen_kinds
            .keys()
            .filter_map(|(_, uk)| root_db_id_from_rdb_user_key(uk)),
    );
    for &(db_id, index_oid) in &plan.vector_index_keys {
        let root = catalog_pin.root_of(db_id).ok_or_else(|| {
            fail(format!(
                "vector index ({db_id}, {index_oid}) references missing database {db_id} in catalog pin"
            ))
        })?;
        roots.insert(root);
    }
    for (k, v) in &plan.passthrough_kv {
        if k.starts_with(bkeys::META) {
            let meta = decode_ref(v).map_err(|e| fail(format!("decode branch meta: {e}")))?;
            if meta.status == BranchStatus::Active
                && let Some(db) = catalog_pin.database_for_branch(meta.branch_id.as_str())
            {
                roots.insert(db.parent_db_id.unwrap_or(db.db_id));
            }
        } else if k.starts_with(bkeys::OVERLAY) {
            let (_, uk) = bkeys::decode_branch_overlay_key(k)
                .map_err(|e| fail(format!("decode branch overlay key: {e}")))?;
            roots.extend(root_db_id_from_rdb_user_key(uk));
        } else if k.starts_with(bkeys::HIST) {
            let (uk, _) = bkeys::decode_branch_hist_key(k)
                .map_err(|e| fail(format!("decode branch hist key: {e}")))?;
            roots.extend(root_db_id_from_rdb_user_key(&uk));
        } else if k.starts_with(bkeys::OHIST) {
            let (_, uk, _) = bkeys::decode_branch_ohist_key(k)
                .map_err(|e| fail(format!("decode branch ohist key: {e}")))?;
            roots.extend(root_db_id_from_rdb_user_key(&uk));
        }
    }
    Ok(roots)
}

fn expected_vector_index_keys(
    plan: &InspectionPlan,
    catalog_pin: &CatalogPin,
) -> Result<BTreeSet<(u32, u32)>, MaintenanceError> {
    let store_roots = proven_store_root_db_ids(plan, catalog_pin)?;
    let mut expected = catalog_pin.expected_vector_indexes(&store_roots)?;
    expected.extend(plan.vector_index_keys.iter().copied());
    Ok(expected)
}

fn verify_vector_indexes(
    dst_snap: &Snapshot,
    dest_store: &Store,
    vector_index_keys: &BTreeSet<(u32, u32)>,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
) -> Result<u64, MaintenanceError> {
    let vec_catalog = catalog_pin.vector_index_map();
    let mut verified = 0u64;
    for &(db_id, index_oid) in vector_index_keys {
        let Some(ix) = vec_catalog.get(&(db_id, index_oid)) else {
            return Err(fail(format!(
                "vector index ({db_id}, {index_oid}) missing from catalog"
            )));
        };
        let binding = resolve_vector_binding(catalog_pin, ix, VectorRowErrors::VERIFY)?;
        let mut expected_pks = BTreeSet::new();
        for_each_vector_row(
            dst_snap,
            ix,
            &binding,
            slab,
            VectorRowErrors::VERIFY,
            |pk, _| {
                expected_pks.insert(pk);
            },
        )?;
        verify_persisted_vector_index(
            (db_id, index_oid),
            dest_store,
            slab,
            binding.expected,
            &expected_pks,
        )
        .map_err(|e| {
            fail(format!(
                "verify rebuilt vector index \"{}\" ({db_id}, {index_oid}): {e}",
                ix.name
            ))
        })?
        .ok_or_else(|| {
            fail(format!(
                "rebuilt vector index \"{}\" ({db_id}, {index_oid}) missing manifest",
                ix.name
            ))
        })?;
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

/// Verify a candidate destination store image in isolation against a pinned source plan.
/// Returns a report marked [`PublicationStatus::StagingVerified`] until publication succeeds.
pub(super) fn verify_candidate_store(
    src_plan: &InspectionPlan,
    src_snap: &Snapshot,
    config: &RebuildConfig,
    dest_store: &Store,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
) -> Result<VerifyReport, MaintenanceError> {
    let started = std::time::Instant::now();
    let dest_id = config.dest_path.display().to_string();
    let dst_snap = dest_store
        .snapshot()
        .map_err(|e| fail(format!("dest snapshot: {e}")))?;
    let dst_plan = inspect_snapshot_with_mode(
        &dest_id,
        dest_store.id(),
        &dst_snap,
        catalog_pin,
        slab,
        InspectionMode::CertifiedTarget,
        config.max_mappings_per_scope,
    )?;
    if dst_plan.pending_row_rewrites != 0
        || dst_plan.pending_index_rewrites != 0
        || dst_plan.pending_vector_rebuilds != 0
    {
        return Err(fail("certified destination still reports pending rewrites"));
    }

    let src_rows = row_bijection_multiset(&src_plan.rows);
    let dst_rows = row_bijection_multiset(&dst_plan.rows);
    if src_rows != dst_rows {
        return Err(fail(format!(
            "row bijection mismatch (source rows={}, dest rows={})",
            src_rows.len(),
            dst_rows.len()
        )));
    }
    if marker_set(src_plan) != marker_set(&dst_plan) {
        return Err(fail("branch/history tombstone or absent marker mismatch"));
    }

    let mut src_seqs = src_plan.sequences.clone();
    let mut dst_seqs = dst_plan.sequences.clone();
    src_seqs.sort();
    dst_seqs.sort();
    if src_seqs != dst_seqs {
        return Err(fail("sequence state mismatch after rebuild"));
    }
    if src_plan.pin.commit_seq != dst_plan.pin.commit_seq
        || src_plan.pin.main_last_gen != dst_plan.pin.main_last_gen
    {
        return Err(fail("commit_seq or main_last_gen mismatch after rebuild"));
    }

    config.trigger_crash(CrashPoint::DuringVerification)?;

    verify_bound_toast_receipts(&dst_snap, &dst_plan, slab)?;
    let mut expected_vector_indexes = expected_vector_index_keys(src_plan, catalog_pin)?;
    expected_vector_indexes.extend(expected_vector_index_keys(&dst_plan, catalog_pin)?);
    let vector_indexes_verified = verify_vector_indexes(
        &dst_snap,
        dest_store,
        &expected_vector_indexes,
        catalog_pin,
        slab,
    )?;

    let branches_verified = verify_branch_views(src_snap, &dst_snap, src_plan, catalog_pin, slab)?;
    let as_of_cuts_verified = verify_as_of_views(src_snap, &dst_snap, src_plan, catalog_pin, slab)?;
    let indexes_verified = dst_plan
        .index_entries
        .iter()
        .filter(|e| e.scope == ScopeKind::Main)
        .count() as u64;

    let mut fp = blake3::Hasher::new();
    fp.update(src_plan.pin.source_fingerprint.as_bytes());
    fp.update(dest_id.as_bytes());
    fp.update(&dest_store.id());
    fp.update(&dst_snap.generation().to_be_bytes());
    fp.update(dst_plan.source_checksum.as_bytes());
    let dest_fingerprint = fp.finalize().to_hex().to_string();

    Ok(VerifyReport {
        source_pin: src_plan.pin.clone(),
        dest_id,
        dest_store_id_hex: hex_bytes(&dest_store.id()),
        dest_generation: dst_snap.generation(),
        dest_fingerprint,
        dest_checksum: dst_plan.source_checksum,
        publication_status: PublicationStatus::StagingVerified,
        rows_verified: dst_rows.len() as u64,
        indexes_verified,
        vector_indexes_verified,
        branches_verified,
        as_of_cuts_verified,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Public standalone verification entry point (opens `dest_path` read-only and verifies it
/// as a certified target store against `catalog_pin`, including `BOUND` TOAST receipts and
/// internal `vector_idx` posting `pk_hash64` checks).
pub fn verify_store(
    dest_path: &Path,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    max_mappings_per_scope: usize,
) -> Result<super::InventoryReport, MaintenanceError> {
    let store = open_store_readonly(dest_path)?;
    let dest_id = dest_path.display().to_string();
    let started = std::time::Instant::now();
    let snap = store
        .snapshot()
        .map_err(|e| fail(format!("dest snapshot: {e}")))?;
    let plan = inspect_snapshot_with_mode(
        &dest_id,
        store.id(),
        &snap,
        catalog_pin,
        slab,
        InspectionMode::CertifiedTarget,
        max_mappings_per_scope,
    )?;
    if plan.pending_row_rewrites != 0
        || plan.pending_index_rewrites != 0
        || plan.pending_vector_rebuilds != 0
    {
        return Err(fail(
            "destination is not clean under the target signed-zero encoding",
        ));
    }
    verify_bound_toast_receipts(&snap, &plan, slab)?;
    let expected_vector_indexes = expected_vector_index_keys(&plan, catalog_pin)?;
    verify_vector_indexes(&snap, &store, &expected_vector_indexes, catalog_pin, slab)?;
    Ok(super::plan_to_inventory_report(
        plan,
        InspectionMode::CertifiedTarget,
        started.elapsed().as_millis() as u64,
    ))
}
