//! Read-only snapshot inspection orchestrator delegating to physical acyclic submodules:
//! - `scan`: quiescence checks, centralized key-tag codec, bounded streaming scan
//! - `provenance`: raw-bit `-0.0` detection, tuple hydration, bounded PK maps, marker resolution
//! - `index`: single-owner B-tree index derivation, bidirectional checks, vector index selection
//! - `integrity`: FK referential integrity verification and bit-exact logical checksums

mod index;
mod integrity;
mod provenance;
mod scan;

use super::{
    CatalogPin, ExitCode, InspectionMode, MaintenanceError, SourcePin, TOOL_REVISION, hex_bytes,
};
use crate::storage::branch_io::{read_main_last_gen_snap, read_persisted_commit_seq_snap};
use branch::keys as bkeys;
use contracts::{rdb::RdbValue, slab::SlabPort};
pub(super) use integrity::hash_values_bit_exact;
pub use provenance::value_has_vector_neg_zero;
pub(super) use scan::{
    ScratchTracker, encode_scoped_live, encode_scoped_marker, parse_branch_id,
    scoped_toast_owner_key,
};
use std::collections::{BTreeMap, BTreeSet};
use volume::Snapshot;

/// Default upper bound on raw KV bytes accumulated during a single snapshot scan (`256 MiB`).
pub const DEFAULT_MAX_RAW_BYTES: u64 = 256 * 1024 * 1024;

/// Physical version scope of an RDB KV entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScopeKind {
    Main,
    Branch(String),
    MainHist(u64),
    BranchHist(String, u64),
}

impl ScopeKind {
    pub fn branch_id(&self) -> Option<&str> {
        match self {
            Self::Branch(b) | Self::BranchHist(b, _) => Some(b.as_str()),
            Self::Main | Self::MainHist(_) => None,
        }
    }
}

/// Source store identity metadata included in inventory and verification reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceIdentity {
    pub source_id: String,
    pub store_id: [u8; 16],
    pub generation: u64,
}

/// Per-object counts accumulated during snapshot inspection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectCounts {
    pub rows_scanned: u64,
    pub rows_to_rewrite: u64,
    pub rows_already_target: u64,
    pub rows_unchanged: u64,
    pub tombstones: u64,
    pub history_entries: u64,
    pub index_entries_scanned: u64,
    pub index_entries_to_rewrite: u64,
    pub vector_indexes: u64,
    pub vector_records: u64,
    pub sequences: u64,
    pub toast_rows: u64,
}

#[derive(Clone, Debug)]
pub(super) struct PlannedRow {
    pub(super) scope: ScopeKind,
    pub(super) root_db_id: u32,
    pub(super) table_oid: u32,
    pub(super) old_pk: Vec<u8>,
    pub(super) target_pk: Vec<u8>,
    pub(super) values: Vec<RdbValue>,
    pub(super) raw_tuple: Vec<u8>,
    pub(super) is_bound_toast: bool,
}

#[derive(Clone, Debug)]
pub(super) struct PlannedMarker {
    pub(super) scope: ScopeKind,
    pub(super) root_db_id: u32,
    pub(super) table_oid: u32,
    pub(super) old_pk: Vec<u8>,
    pub(super) target_pk: Vec<u8>,
    pub(super) absent: bool,
}

#[derive(Clone, Debug)]
pub(super) struct PlannedIndexEntry {
    pub(super) scope: ScopeKind,
    pub(super) old_key: Vec<u8>,
    pub(super) target_key: Vec<u8>,
    pub(super) target_pk: Vec<u8>,
    pub(super) kind: IndexEntryKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IndexEntryKind {
    Live,
    Tombstone,
    Absent,
}

/// Complete validated inspection plan shared by inventory, rebuild, and verification.
pub(super) struct InspectionPlan {
    pub(super) pin: SourcePin,
    pub(super) counts: ObjectCounts,
    pub(super) branches: Vec<String>,
    pub(super) snapshots: Vec<String>,
    pub(super) replay_boundary_seq: u64,
    pub(super) pending_row_rewrites: u64,
    pub(super) pending_index_rewrites: u64,
    pub(super) pending_vector_rebuilds: u64,
    pub(super) source_checksum: String,
    pub(super) raw_bytes_scanned: u64,
    pub(super) peak_scratch_bytes: u64,
    pub(super) saw_acquisition_ledger: bool,
    pub(super) rows: Vec<PlannedRow>,
    pub(super) row_markers: Vec<PlannedMarker>,
    pub(super) index_entries: Vec<PlannedIndexEntry>,
    pub(super) vector_index_keys: BTreeSet<(u32, u32)>,
    pub(super) sequences: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) passthrough_kv: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) hist_gen_kinds: BTreeMap<(u64, Vec<u8>), bkeys::HistoryChangeKind>,
}

impl InspectionPlan {
    pub(super) const fn estimated_peak_scratch_bytes(&self) -> u64 {
        self.peak_scratch_bytes
    }
}

/// Inspect a pinned [`Snapshot`] read-only and produce a validated [`InspectionPlan`].
pub(super) fn inspect_snapshot_with_mode(
    source_id: &str,
    store_id: [u8; 16],
    snap: &Snapshot,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    mode: InspectionMode,
    max_mappings_per_scope: usize,
) -> Result<InspectionPlan, MaintenanceError> {
    if max_mappings_per_scope == 0 {
        return Err(MaintenanceError::new(
            ExitCode::InvalidInput,
            "max_mappings_per_scope must be positive",
        ));
    }

    scan::check_quiescence(snap)?;
    let commit_seq = read_persisted_commit_seq_snap(snap)
        .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, format!("commit_seq: {e}")))?;
    let main_last_gen = read_main_last_gen_snap(snap).map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("main_last_gen: {e}"))
    })?;
    let catalog_fingerprint = catalog_pin.fingerprint()?;

    let mut scanned = scan::scan_snapshot_bounded(snap, catalog_pin, DEFAULT_MAX_RAW_BYTES)?;
    let mut counts = ObjectCounts {
        vector_indexes: scanned.vector_index_keys.len() as u64,
        vector_records: scanned.vector_records_count,
        sequences: scanned.sequences.len() as u64,
        ..ObjectCounts::default()
    };

    let prov = provenance::hydrate_and_plan_rows(
        scanned.raw_rows,
        catalog_pin,
        slab,
        mode,
        max_mappings_per_scope,
        &mut counts,
        &mut scanned.scratch,
    )?;

    let idx = index::verify_and_plan_indexes(
        index::IndexPlanInput {
            rows: &prov.rows,
            raw_indexes: scanned.raw_indexes,
            moved_tables: &prov.moved_tables,
            vector_index_keys: &scanned.vector_index_keys,
            catalog_pin,
            mode,
        },
        &mut counts,
        &mut scanned.scratch,
    )?;

    integrity::verify_main_fks(catalog_pin, &prov.rows)?;

    let mut branches: Vec<String> = scanned.branches_seen.into_iter().collect();
    branches.sort();
    let mut snapshots: Vec<String> = catalog_pin
        .snapshots
        .iter()
        .map(|s| format!("{}:{}@{}", s.db_id, s.snapshot_id, s.snapshot_seq))
        .collect();
    snapshots.sort();

    let source_checksum =
        integrity::compute_logical_checksum(&prov.rows, &prov.row_markers, &scanned.sequences);
    let mut fp_hasher = blake3::Hasher::new();
    fp_hasher.update(source_id.as_bytes());
    fp_hasher.update(&store_id);
    fp_hasher.update(&snap.generation().to_be_bytes());
    fp_hasher.update(&commit_seq.to_be_bytes());
    fp_hasher.update(&main_last_gen.to_be_bytes());
    fp_hasher.update(catalog_fingerprint.as_bytes());
    fp_hasher.update(source_checksum.as_bytes());
    let source_fingerprint = fp_hasher.finalize().to_hex().to_string();

    let (pending_row_rewrites, pending_index_rewrites) = match mode {
        InspectionMode::SourceLegacy => (counts.rows_to_rewrite, counts.index_entries_to_rewrite),
        InspectionMode::CertifiedTarget => (0, 0),
    };

    Ok(InspectionPlan {
        pin: SourcePin {
            source_id: source_id.to_owned(),
            store_id_hex: hex_bytes(&store_id),
            store_generation: snap.generation(),
            commit_seq,
            main_last_gen,
            catalog_epoch: catalog_pin.schema_epoch,
            catalog_fingerprint,
            source_fingerprint,
            tool_revision: TOOL_REVISION.to_owned(),
        },
        counts,
        branches,
        snapshots,
        replay_boundary_seq: commit_seq.max(main_last_gen),
        pending_row_rewrites,
        pending_index_rewrites,
        pending_vector_rebuilds: idx.vector_indexes_to_rebuild.len() as u64,
        source_checksum,
        raw_bytes_scanned: scanned.raw_bytes_scanned,
        peak_scratch_bytes: scanned.scratch.peak(),
        saw_acquisition_ledger: scanned.saw_acquisition_ledger,
        rows: prov.rows,
        row_markers: prov.row_markers,
        index_entries: idx.index_entries,
        vector_index_keys: scanned.vector_index_keys,
        sequences: scanned.sequences,
        passthrough_kv: scanned.passthrough_kv,
        hist_gen_kinds: scanned.hist_gen_kinds,
    })
}
