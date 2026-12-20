//! Read-only snapshot inspection, provenance validation, raw-bit `-0.0` detection,
//! bounded old-to-new PK mapping, collision checks, and mixed/ambiguous state rejection.

use super::{
    CatalogPin, ExitCode, InspectionMode, MaintenanceError, SourcePin, TOOL_REVISION, hex_bytes,
};
use crate::{
    catalog::{IndexMeta, IndexMethod, TableConstraint, TableMeta},
    expr::prepare_missing_defaults,
    storage::{
        branch_io::{RDB_COMMIT_SEQ_KEY, read_main_last_gen_snap, read_persisted_commit_seq_snap},
        keys::{
            RDB_NS_PREFIX, encode_key_with_values, encode_order_key, encode_target_key_with_values,
            encode_target_order_key,
        },
        tuple::{collect_toast_ptrs_raw, decode_tuple, toast},
    },
};
use branch::keys as bkeys;
use contracts::{
    branch::BranchId,
    rdb::RdbValue,
    slab::{SlabPort, release_intent::RDB_VECTOR_PREFIX},
};
use std::collections::{BTreeMap, BTreeSet};
use volume::{SCAN_PAGE, Snapshot};

const RDB_CLONES_PREFIX: &[u8] = b"\x83rdb_sys/clone/";
const RDB_DROPS_PREFIX: &[u8] = b"\x83rdb_sys/drop/";
const RDB_TS_PREFIX: &[u8] = b"\x83rdb_sys/time/";
const RDB_OUTBOX_PREFIX: &[u8] = b"\x83rdb_ob/";
const RDB_OUTBOX_CLAIM_PREFIX: &[u8] = b"\x83rdb_oc/";
const TABLE_KEY_PREFIX: &[u8] = contracts::storage::TABLE_KEY_PREFIX;
const RELEASE_INTENT_PREFIX: &[u8] = contracts::slab::release_intent::RELEASE_INTENT_PREFIX;
const ACQUISITION_PREFIX: &[u8] = contracts::slab::acquisition::PREFIX;
const SLAB_OWNER_PREFIX: &[u8] = b"\x80repl/slab/owner/v1/";
const TABLE_RELEASE_PREFIX: &[u8] = contracts::slab::acquisition::row::RELEASE;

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

type ScopePkMaps = BTreeMap<(ScopeKind, u32, u32), BTreeMap<Vec<u8>, Vec<u8>>>;
type PkCandidates = BTreeMap<(u32, u32, Vec<u8>), BTreeSet<Vec<u8>>>;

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
    pub(super) rows: Vec<PlannedRow>,
    pub(super) row_markers: Vec<PlannedMarker>,
    pub(super) index_entries: Vec<PlannedIndexEntry>,
    pub(super) vector_index_keys: BTreeSet<(u32, u32)>,
    pub(super) sequences: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) passthrough_kv: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) hist_gen_kinds: BTreeMap<(u64, Vec<u8>), bkeys::HistoryChangeKind>,
}

impl InspectionPlan {
    pub(super) fn estimated_peak_scratch_bytes(&self) -> u64 {
        let base = self.raw_bytes_scanned.saturating_mul(2);
        base.max(16 * 1024 * 1024)
    }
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
    fn take<'a>(c: &mut &'a [u8], n: usize) -> Result<&'a [u8], MaintenanceError> {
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
    match tag {
        0x00 => Ok(false),
        0x01 => {
            take(cur, 1)?;
            Ok(false)
        }
        0x02 | 0x03 | 0x08 => {
            take(cur, 8)?;
            Ok(false)
        }
        0x04..=0x06 => loop {
            let b = take(cur, 1)?[0];
            if b == 0x00 {
                let next = take(cur, 1)?[0];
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
            take(cur, 16)?;
            Ok(false)
        }
        0x09 => {
            let dim = u32::from_be_bytes(take(cur, 4)?.try_into().map_err(|_| {
                MaintenanceError::new(ExitCode::SourceUnsafe, "bad vector dim bytes")
            })?) as usize;
            let mut has_zero = false;
            for _ in 0..dim {
                let raw = u64::from_be_bytes(take(cur, 8)?.try_into().map_err(|_| {
                    MaintenanceError::new(ExitCode::SourceUnsafe, "bad vector element bytes")
                })?);
                if raw == 0x8000_0000_0000_0000u64 || raw == 0x7fff_ffff_ffff_ffffu64 {
                    has_zero = true;
                }
            }
            Ok(has_zero)
        }
        0x0A => {
            let len = u32::from_be_bytes(take(cur, 4)?.try_into().map_err(|_| {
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

fn check_no_pending_prefix(
    snap: &Snapshot,
    prefix: &[u8],
    what: &str,
) -> Result<(), MaintenanceError> {
    if !snap.may_contain_prefix(prefix) {
        return Ok(());
    }
    let page = snap
        .scan_prefix(prefix, None, 1)
        .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, format!("scan {what}: {e}")))?;
    if !page.entries.is_empty() {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            format!("source store is not quiescent: pending {what} present"),
        ));
    }
    Ok(())
}

fn parse_rdb_row_user_key(key: &[u8]) -> Result<(u32, u32, Vec<u8>), MaintenanceError> {
    let base = RDB_NS_PREFIX.len() + 1;
    if key.len() < base + 8 {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            "corrupt RDB row key length",
        ));
    }
    let root_db_id = u32::from_be_bytes(
        key[base..base + 4]
            .try_into()
            .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad row db_id"))?,
    );
    let table_oid = u32::from_be_bytes(
        key[base + 4..base + 8]
            .try_into()
            .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad row table_oid"))?,
    );
    Ok((root_db_id, table_oid, key[base + 8..].to_vec()))
}

fn parse_rdb_index_user_key(key: &[u8]) -> Result<(u32, u32, u32, Vec<u8>), MaintenanceError> {
    let base = RDB_NS_PREFIX.len() + 1;
    if key.len() < base + 12 {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            "corrupt RDB index key length",
        ));
    }
    let root_db_id = u32::from_be_bytes(
        key[base..base + 4]
            .try_into()
            .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad index db_id"))?,
    );
    let table_oid = u32::from_be_bytes(
        key[base + 4..base + 8]
            .try_into()
            .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad index table_oid"))?,
    );
    let index_oid = u32::from_be_bytes(
        key[base + 8..base + 12]
            .try_into()
            .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad index oid"))?,
    );
    Ok((root_db_id, table_oid, index_oid, key[base + 12..].to_vec()))
}

fn is_rdb_index_key(key: &[u8]) -> bool {
    key.starts_with(RDB_NS_PREFIX) && key.get(RDB_NS_PREFIX.len()) == Some(&b'i')
}

fn is_rdb_row_key(key: &[u8]) -> bool {
    key.starts_with(RDB_NS_PREFIX) && key.get(RDB_NS_PREFIX.len()) == Some(&b'r')
}

fn is_rdb_seq_key(key: &[u8]) -> bool {
    key.starts_with(RDB_NS_PREFIX) && key.get(RDB_NS_PREFIX.len()) == Some(&b'q')
}

fn is_known_passthrough(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(RDB_TS_PREFIX)
        || key.starts_with(RDB_OUTBOX_PREFIX)
        || key == RDB_COMMIT_SEQ_KEY
        || key.starts_with(ACQUISITION_PREFIX)
        || key.starts_with(SLAB_OWNER_PREFIX)
        || key.starts_with(TABLE_RELEASE_PREFIX)
        || (bkeys::is_internal_branch_key(key)
            && !key.starts_with(bkeys::OVERLAY)
            && !key.starts_with(bkeys::HIST)
            && !key.starts_with(bkeys::OHIST)
            && !key.starts_with(bkeys::HIST_GEN))
}

struct RawRowEntry {
    scope: ScopeKind,
    root_db_id: u32,
    table_oid: u32,
    stored_pk: Vec<u8>,
    payload: RawOverlayValue,
}

struct RawIndexEntry {
    scope: ScopeKind,
    root_db_id: u32,
    table_oid: u32,
    full_user_key: Vec<u8>,
    payload: RawOverlayValue,
}

enum RawOverlayValue {
    Live(Vec<u8>),
    Tombstone,
    Absent,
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

    // Step 1: verify quiescent, ordered, recoverable source generation.
    branch::require_ordered_history(snap).map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("history format: {e}"))
    })?;
    for (prefix, what) in [
        (RDB_CLONES_PREFIX, "clone intent"),
        (RDB_DROPS_PREFIX, "drop checkpoint"),
        (bkeys::MERGE_PROGRESS, "branch merge"),
        (RELEASE_INTENT_PREFIX, "slab release intent"),
        (RDB_OUTBOX_CLAIM_PREFIX, "outbox claim"),
    ] {
        check_no_pending_prefix(snap, prefix, what)?;
    }

    let commit_seq = read_persisted_commit_seq_snap(snap)
        .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, format!("commit_seq: {e}")))?;
    let main_last_gen = read_main_last_gen_snap(snap).map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("main_last_gen: {e}"))
    })?;
    let catalog_fingerprint = catalog_pin.fingerprint()?;

    let vec_catalog = catalog_pin.vector_index_map();
    let mut raw_rows = Vec::new();
    let mut raw_indexes = Vec::new();
    let mut sequences = Vec::new();
    let mut passthrough_kv = Vec::new();
    let mut hist_gen_kinds = BTreeMap::new();
    let mut vector_index_keys = BTreeSet::new();
    let mut vector_records_count = 0u64;
    let mut raw_bytes_scanned = 0u64;
    let mut branches_seen = BTreeSet::new();

    let mut cursor: Option<Vec<u8>> = None;
    let mut all_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    loop {
        let page = snap.scan(cursor.as_deref(), SCAN_PAGE).map_err(|e| {
            MaintenanceError::new(ExitCode::SourceUnsafe, format!("scan store: {e}"))
        })?;
        if page.entries.is_empty() {
            break;
        }
        let next = page.next_cursor.clone();
        all_entries.extend(page.entries.iter().cloned());
        if next.is_none() {
            break;
        }
        cursor = next;
    }

    for (k, v) in all_entries {
        raw_bytes_scanned = raw_bytes_scanned.saturating_add((k.len() + v.len()) as u64);

        if is_rdb_row_key(&k) {
            let (db, oid, pk) = parse_rdb_row_user_key(&k)?;
            raw_rows.push(RawRowEntry {
                scope: ScopeKind::Main,
                root_db_id: db,
                table_oid: oid,
                stored_pk: pk,
                payload: RawOverlayValue::Live(v),
            });
        } else if is_rdb_index_key(&k) {
            let (db, oid, _, _) = parse_rdb_index_user_key(&k)?;
            raw_indexes.push(RawIndexEntry {
                scope: ScopeKind::Main,
                root_db_id: db,
                table_oid: oid,
                full_user_key: k,
                payload: RawOverlayValue::Live(v),
            });
        } else if is_rdb_seq_key(&k) {
            sequences.push((k, v));
        } else if k.starts_with(RDB_VECTOR_PREFIX) {
            let rest = &k[RDB_VECTOR_PREFIX.len()..];
            if rest.len() < 9 {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    "corrupt vector index key length",
                ));
            }
            let db_id = u32::from_be_bytes(
                rest[0..4]
                    .try_into()
                    .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad vec db_id"))?,
            );
            let index_oid = u32::from_be_bytes(
                rest[4..8]
                    .try_into()
                    .map_err(|_| MaintenanceError::new(ExitCode::SourceUnsafe, "bad vec oid"))?,
            );
            let subtag = rest[8];
            if subtag == b'r' {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    "pending vector directory release intent present",
                ));
            }
            if !matches!(subtag, b'm' | b'p' | b'v' | b'k') {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("unknown vector index subtag 0x{subtag:02x}"),
                ));
            }
            if !vec_catalog.contains_key(&(db_id, index_oid)) {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("vector index ({db_id}, {index_oid}) missing from catalog pin"),
                ));
            }
            vector_index_keys.insert((db_id, index_oid));
            if subtag == b'k' {
                vector_records_count = vector_records_count.saturating_add(1);
            }
            // Vector entries are rebuilt from tuples, never blindly copied.
        } else if k.starts_with(bkeys::OVERLAY) {
            let (bid, uk) = bkeys::decode_branch_overlay_key(&k)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
            branches_seen.insert(bid.to_string());
            let payload = match bkeys::decode_overlay_value(&v)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?
            {
                bkeys::OverlayEntry::Live(raw) => RawOverlayValue::Live(raw.to_vec()),
                bkeys::OverlayEntry::Tombstone => RawOverlayValue::Tombstone,
            };
            if is_rdb_row_key(uk) {
                let (db, oid, pk) = parse_rdb_row_user_key(uk)?;
                raw_rows.push(RawRowEntry {
                    scope: ScopeKind::Branch(bid.to_string()),
                    root_db_id: db,
                    table_oid: oid,
                    stored_pk: pk,
                    payload,
                });
            } else if is_rdb_index_key(uk) {
                let (db, oid, _, _) = parse_rdb_index_user_key(uk)?;
                raw_indexes.push(RawIndexEntry {
                    scope: ScopeKind::Branch(bid.to_string()),
                    root_db_id: db,
                    table_oid: oid,
                    full_user_key: uk.to_vec(),
                    payload,
                });
            } else {
                passthrough_kv.push((k, v));
            }
        } else if k.starts_with(bkeys::HIST) {
            let (uk, write_gen) = bkeys::decode_branch_hist_key(&k)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
            let payload = match bkeys::decode_overlay_value(&v)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?
            {
                bkeys::OverlayEntry::Live(raw) => RawOverlayValue::Live(raw.to_vec()),
                bkeys::OverlayEntry::Tombstone => RawOverlayValue::Tombstone,
            };
            if is_rdb_row_key(&uk) {
                let (db, oid, pk) = parse_rdb_row_user_key(&uk)?;
                raw_rows.push(RawRowEntry {
                    scope: ScopeKind::MainHist(write_gen),
                    root_db_id: db,
                    table_oid: oid,
                    stored_pk: pk,
                    payload,
                });
            } else if is_rdb_index_key(&uk) {
                let (db, oid, _, _) = parse_rdb_index_user_key(&uk)?;
                raw_indexes.push(RawIndexEntry {
                    scope: ScopeKind::MainHist(write_gen),
                    root_db_id: db,
                    table_oid: oid,
                    full_user_key: uk,
                    payload,
                });
            } else {
                passthrough_kv.push((k, v));
            }
        } else if k.starts_with(bkeys::OHIST) {
            let (bid, uk, write_gen) = bkeys::decode_branch_ohist_key(&k)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
            branches_seen.insert(bid.to_string());
            let payload = match bkeys::decode_overlay_history_value(&v)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?
            {
                bkeys::OverlayHistoryEntry::Live(raw) => RawOverlayValue::Live(raw.to_vec()),
                bkeys::OverlayHistoryEntry::Tombstone => RawOverlayValue::Tombstone,
                bkeys::OverlayHistoryEntry::Absent => RawOverlayValue::Absent,
            };
            if is_rdb_row_key(&uk) {
                let (db, oid, pk) = parse_rdb_row_user_key(&uk)?;
                raw_rows.push(RawRowEntry {
                    scope: ScopeKind::BranchHist(bid.to_string(), write_gen),
                    root_db_id: db,
                    table_oid: oid,
                    stored_pk: pk,
                    payload,
                });
            } else if is_rdb_index_key(&uk) {
                let (db, oid, _, _) = parse_rdb_index_user_key(&uk)?;
                raw_indexes.push(RawIndexEntry {
                    scope: ScopeKind::BranchHist(bid.to_string(), write_gen),
                    root_db_id: db,
                    table_oid: oid,
                    full_user_key: uk,
                    payload,
                });
            } else {
                passthrough_kv.push((k, v));
            }
        } else if k.starts_with(bkeys::HIST_GEN) {
            let (write_gen, uk) = bkeys::decode_branch_hist_gen_key(&k)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
            let kind = bkeys::decode_history_change_kind(&v)
                .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
            if is_rdb_row_key(uk) || is_rdb_index_key(uk) {
                hist_gen_kinds.insert((write_gen, uk.to_vec()), kind);
            } else {
                passthrough_kv.push((k, v));
            }
        } else if is_known_passthrough(&k) {
            passthrough_kv.push((k, v));
        } else {
            return Err(MaintenanceError::new(
                ExitCode::SourceUnsafe,
                format!(
                    "unknown key prefix in source store (coverage incomplete): 0x{}",
                    hex_bytes(&k[..k.len().min(16)])
                ),
            ));
        }
    }

    // Also include branches registered in the catalog pin.
    for db in &catalog_pin.databases {
        if let Some(bid) = &db.branch_id {
            branches_seen.insert(bid.clone());
        }
    }

    // Step 2: hydrate live rows, verify provenance, inspect raw bits, build bounded PK maps.
    let mut counts = ObjectCounts {
        vector_indexes: vector_index_keys.len() as u64,
        vector_records: vector_records_count,
        sequences: sequences.len() as u64,
        ..ObjectCounts::default()
    };

    let mut rows = Vec::new();
    let mut pending_markers = Vec::new();
    let mut scope_pk_maps: ScopePkMaps = BTreeMap::new();
    let mut scope_target_pks: BTreeMap<(ScopeKind, u32, u32), BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut global_pk_candidates: PkCandidates = BTreeMap::new();
    let mut moved_tables: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut missing_defaults_cache: BTreeMap<(u32, u32, u64), Vec<RdbValue>> = BTreeMap::new();
    let mut saw_legacy = false;
    let mut saw_target = false;

    for entry in raw_rows {
        let is_history = matches!(
            entry.scope,
            ScopeKind::MainHist(_) | ScopeKind::BranchHist(_, _)
        );
        if is_history {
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
                // Ensure every TOAST pointer resolves cleanly during inspection.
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

                let (old_pk, target_pk) = if tbl.primary_key_cols.is_empty() {
                    // Rowid table: must be a 9-byte Int8 order key; never rewrite rowid.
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
                        encode_order_key(&pk_vals),
                        encode_target_order_key(&pk_vals),
                    )
                };

                if old_pk == target_pk {
                    if entry.stored_pk != old_pk {
                        return Err(MaintenanceError::new(
                            ExitCode::SourceUnsafe,
                            format!(
                                "source row key mismatch on {}.{} (table_oid={})",
                                tbl.schema_name, tbl.name, tbl.table_oid
                            ),
                        ));
                    }
                    counts.rows_unchanged = counts.rows_unchanged.saturating_add(1);
                } else if entry.stored_pk == old_pk {
                    saw_legacy = true;
                    counts.rows_to_rewrite = counts.rows_to_rewrite.saturating_add(1);
                    moved_tables.insert((entry.root_db_id, entry.table_oid));
                } else if entry.stored_pk == target_pk {
                    saw_target = true;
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

                if saw_legacy && saw_target {
                    return Err(MaintenanceError::new(
                        ExitCode::MixedState,
                        "source store contains mixed legacy and target-encoded signed-zero vector keys",
                    ));
                }
                if mode == InspectionMode::CertifiedTarget && saw_legacy {
                    return Err(MaintenanceError::new(
                        ExitCode::MixedState,
                        "certified target check found legacy signed-zero row keys",
                    ));
                }
                if mode == InspectionMode::SourceLegacy && saw_target {
                    return Err(MaintenanceError::new(
                        ExitCode::MixedState,
                        "source legacy inventory found already-target-encoded signed-zero row keys",
                    ));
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
                let targets = scope_target_pks.entry(scope_key).or_default();
                if !targets.insert(target_pk.clone()) {
                    return Err(MaintenanceError::new(
                        ExitCode::CollisionOrAmbiguous,
                        format!(
                            "PK collision detected after target encoding on {}.{}",
                            tbl.schema_name, tbl.name
                        ),
                    ));
                }
                map.insert(entry.stored_pk.clone(), target_pk.clone());
                global_pk_candidates
                    .entry((entry.root_db_id, entry.table_oid, entry.stored_pk.clone()))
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

    // Resolve tombstones and Absent markers without guessing zero signs.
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

    // Build expected Main index entries from hydrated tuples & check bidirectional correspondence.
    let mut live_by_scope_table: BTreeMap<(ScopeKind, u32, u32), Vec<&PlannedRow>> =
        BTreeMap::new();
    for r in &rows {
        live_by_scope_table
            .entry((r.scope.clone(), r.root_db_id, r.table_oid))
            .or_default()
            .push(r);
    }

    // Map old index key -> (new index key, target_pk) from live rows (by scope).
    let mut index_entries = Vec::new();
    let mut saw_index_legacy = false;
    let mut saw_index_target = false;

    // Organize raw source index entries by scope & full_user_key.
    let mut raw_idx_by_scope: BTreeMap<ScopeKind, BTreeMap<Vec<u8>, RawIndexEntry>> =
        BTreeMap::new();
    for entry in raw_indexes {
        counts.index_entries_scanned = counts.index_entries_scanned.saturating_add(1);
        raw_idx_by_scope
            .entry(entry.scope.clone())
            .or_default()
            .insert(entry.full_user_key.clone(), entry);
    }

    // Check Main live rows <-> Main live index entries bidirectionally, and check uniqueness.
    let mut matched_main_idx_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_main_target_idx_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let main_raw_idx = raw_idx_by_scope.get(&ScopeKind::Main);

    for r in &rows {
        if r.scope != ScopeKind::Main {
            continue;
        }
        let tbl = catalog_pin
            .resolve_table(r.root_db_id, r.table_oid, None)
            .ok_or_else(|| {
                MaintenanceError::new(ExitCode::SourceUnsafe, "missing table during index check")
            })?;
        for ix in catalog_pin.resolve_indexes(r.root_db_id, r.table_oid, None) {
            if ix.method != IndexMethod::BTree {
                continue;
            }
            let Some(col_indices) = resolve_index_cols(tbl, ix)? else {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("index \"{}\" references missing column", ix.name),
                ));
            };
            if ix.unique && col_indices.iter().any(|&i| r.values[i].is_null()) {
                continue;
            }
            let legacy_key = encode_key_with_values(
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
            if !seen_main_target_idx_keys.insert(target_key.clone()) {
                return Err(MaintenanceError::new(
                    ExitCode::CollisionOrAmbiguous,
                    format!(
                        "unique index collision after target encoding on index \"{}\" (table \"{}\")",
                        ix.name, tbl.name
                    ),
                ));
            }
            let expected_source_key = match mode {
                InspectionMode::SourceLegacy => &legacy_key,
                InspectionMode::CertifiedTarget => &target_key,
            };
            let found = main_raw_idx.and_then(|m| m.get(expected_source_key));
            let Some(RawIndexEntry {
                payload: RawOverlayValue::Live(stored_pk),
                ..
            }) = found
            else {
                // Detect mixed state if the opposite encoding is present!
                let alt_key = match mode {
                    InspectionMode::SourceLegacy => &target_key,
                    InspectionMode::CertifiedTarget => &legacy_key,
                };
                if legacy_key != target_key && main_raw_idx.and_then(|m| m.get(alt_key)).is_some() {
                    return Err(MaintenanceError::new(
                        ExitCode::MixedState,
                        format!(
                            "index \"{}\" contains entries from the wrong signed-zero encoding",
                            ix.name
                        ),
                    ));
                }
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!(
                        "stale index \"{}\": missing expected entry for row in table \"{}\"",
                        ix.name, tbl.name
                    ),
                ));
            };
            let expected_stored_pk = match mode {
                InspectionMode::SourceLegacy => &r.old_pk,
                InspectionMode::CertifiedTarget => &r.target_pk,
            };
            if stored_pk != expected_stored_pk {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!(
                        "stale index \"{}\": entry PK value disagrees with row key",
                        ix.name
                    ),
                ));
            }
            matched_main_idx_keys.insert(expected_source_key.clone());
            if legacy_key != target_key {
                match mode {
                    InspectionMode::SourceLegacy => {
                        saw_index_legacy = true;
                        counts.index_entries_to_rewrite =
                            counts.index_entries_to_rewrite.saturating_add(1);
                    }
                    InspectionMode::CertifiedTarget => saw_index_target = true,
                }
            }
            index_entries.push(PlannedIndexEntry {
                scope: ScopeKind::Main,
                old_key: expected_source_key.clone(),
                target_key,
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

    // Handle branch overlay, main history, and branch overlay history index entries.
    // Build a global old-index-key -> target-index-key map from every live row across all scopes
    // so history/overlay index entries can be verified and remapped without guessing zero signs.
    let mut global_idx_key_candidates: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut global_idx_val_candidates: BTreeMap<(u32, u32, Vec<u8>), BTreeSet<Vec<u8>>> =
        BTreeMap::new();
    for r in &rows {
        let Some(tbl) = catalog_pin.resolve_table(r.root_db_id, r.table_oid, r.scope.branch_id())
        else {
            continue;
        };
        for ix in catalog_pin.resolve_indexes(r.root_db_id, r.table_oid, r.scope.branch_id()) {
            if ix.method != IndexMethod::BTree {
                continue;
            }
            let Some(col_indices) = resolve_index_cols(tbl, ix)? else {
                continue;
            };
            if ix.unique && col_indices.iter().any(|&i| r.values[i].is_null()) {
                continue;
            }
            let leg_k = encode_key_with_values(
                b'i',
                r.root_db_id,
                r.table_oid,
                Some(ix.index_oid),
                col_indices.iter().map(|&i| &r.values[i]),
                (!ix.unique).then_some(r.old_pk.as_slice()),
            );
            let tgt_k = encode_target_key_with_values(
                b'i',
                r.root_db_id,
                r.table_oid,
                Some(ix.index_oid),
                col_indices.iter().map(|&i| &r.values[i]),
                (!ix.unique).then_some(r.target_pk.as_slice()),
            );
            global_idx_key_candidates
                .entry(leg_k.clone())
                .or_default()
                .insert(tgt_k.clone());
            global_idx_key_candidates
                .entry(tgt_k.clone())
                .or_default()
                .insert(tgt_k);
            let src_pk = match mode {
                InspectionMode::SourceLegacy => &r.old_pk,
                InspectionMode::CertifiedTarget => &r.target_pk,
            };
            global_idx_val_candidates
                .entry((r.root_db_id, r.table_oid, src_pk.clone()))
                .or_default()
                .insert(r.target_pk.clone());
        }
    }

    for (scope, entries) in raw_idx_by_scope {
        if scope == ScopeKind::Main {
            continue;
        }
        // Track live row index keys in this scope for overlay uniqueness/correspondence checks.
        let mut scope_live_idx: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
        if let Some(tbl_keys) = live_by_scope_table
            .keys()
            .filter(|(s, _, _)| s == &scope)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .next()
            .map(|_| rows.iter().filter(|r| r.scope == scope).collect::<Vec<_>>())
        {
            for r in tbl_keys {
                let tbl = catalog_pin
                    .resolve_table(r.root_db_id, r.table_oid, scope.branch_id())
                    .ok_or_else(|| {
                        MaintenanceError::new(
                            ExitCode::SourceUnsafe,
                            "missing table for overlay index",
                        )
                    })?;
                for ix in catalog_pin.resolve_indexes(r.root_db_id, r.table_oid, scope.branch_id())
                {
                    if ix.method != IndexMethod::BTree {
                        continue;
                    }
                    let Some(col_indices) = resolve_index_cols(tbl, ix)? else {
                        continue;
                    };
                    if ix.unique && col_indices.iter().any(|&i| r.values[i].is_null()) {
                        continue;
                    }
                    let leg_k = encode_key_with_values(
                        b'i',
                        r.root_db_id,
                        r.table_oid,
                        Some(ix.index_oid),
                        col_indices.iter().map(|&i| &r.values[i]),
                        (!ix.unique).then_some(r.old_pk.as_slice()),
                    );
                    let tgt_k = encode_target_key_with_values(
                        b'i',
                        r.root_db_id,
                        r.table_oid,
                        Some(ix.index_oid),
                        col_indices.iter().map(|&i| &r.values[i]),
                        (!ix.unique).then_some(r.target_pk.as_slice()),
                    );
                    let src_k = match mode {
                        InspectionMode::SourceLegacy => leg_k,
                        InspectionMode::CertifiedTarget => tgt_k.clone(),
                    };
                    scope_live_idx.insert(src_k, (tgt_k, r.target_pk.clone()));
                }
            }
        }

        for (old_key, entry) in entries {
            let (kind, target_key, target_pk) = match entry.payload {
                RawOverlayValue::Live(stored_pk) => {
                    let (tk, tpk) = if let Some(pair) = scope_live_idx.get(&old_key) {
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
                RawOverlayValue::Tombstone => {
                    let tk =
                        resolve_index_key_without_guessing(&old_key, &global_idx_key_candidates)?;
                    (IndexEntryKind::Tombstone, tk, Vec::new())
                }
                RawOverlayValue::Absent => {
                    let tk =
                        resolve_index_key_without_guessing(&old_key, &global_idx_key_candidates)?;
                    (IndexEntryKind::Absent, tk, Vec::new())
                }
            };
            if old_key != target_key {
                match mode {
                    InspectionMode::SourceLegacy => {
                        saw_index_legacy = true;
                        counts.index_entries_to_rewrite =
                            counts.index_entries_to_rewrite.saturating_add(1);
                    }
                    InspectionMode::CertifiedTarget => saw_index_target = true,
                }
            }
            index_entries.push(PlannedIndexEntry {
                scope: scope.clone(),
                old_key,
                target_key,
                target_pk,
                kind,
            });
        }
    }

    if saw_index_legacy && saw_index_target {
        return Err(MaintenanceError::new(
            ExitCode::MixedState,
            "source store contains mixed legacy and target-encoded index keys",
        ));
    }

    // Verify foreign-key targets exist in Main under the target encoding.
    verify_main_fks(catalog_pin, &rows)?;

    // Determine which vector indexes depend on moved tables (or always rebuild when certified check fails).
    let mut vector_indexes_to_rebuild = BTreeSet::new();
    for &(db_id, index_oid) in &vector_index_keys {
        if let Some(ix) = vec_catalog.get(&(db_id, index_oid)) {
            let root = catalog_pin.root_of(db_id).unwrap_or(db_id);
            if mode == InspectionMode::SourceLegacy && moved_tables.contains(&(root, ix.table_oid))
            {
                vector_indexes_to_rebuild.insert((db_id, index_oid));
            }
        }
    }

    let mut branches: Vec<String> = branches_seen.into_iter().collect();
    branches.sort();
    let mut snapshots: Vec<String> = catalog_pin
        .snapshots
        .iter()
        .map(|s| format!("{}:{}@{}", s.db_id, s.snapshot_id, s.snapshot_seq))
        .collect();
    snapshots.sort();

    // Compute deterministic logical checksum over hydrated tuples (independent of key bytes!).
    let source_checksum = compute_logical_checksum(&rows, &row_markers, &sequences);
    let mut fp_hasher = blake3::Hasher::new();
    fp_hasher.update(source_id.as_bytes());
    fp_hasher.update(&store_id);
    fp_hasher.update(&snap.generation().to_be_bytes());
    fp_hasher.update(&commit_seq.to_be_bytes());
    fp_hasher.update(&main_last_gen.to_be_bytes());
    fp_hasher.update(catalog_fingerprint.as_bytes());
    fp_hasher.update(source_checksum.as_bytes());
    let source_fingerprint = fp_hasher.finalize().to_hex().to_string();

    let pending_row_rewrites = match mode {
        InspectionMode::SourceLegacy => counts.rows_to_rewrite,
        InspectionMode::CertifiedTarget => 0,
    };
    let pending_index_rewrites = match mode {
        InspectionMode::SourceLegacy => counts.index_entries_to_rewrite,
        InspectionMode::CertifiedTarget => 0,
    };
    let pending_vector_rebuilds = vector_indexes_to_rebuild.len() as u64;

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
        pending_vector_rebuilds,
        source_checksum,
        raw_bytes_scanned,
        rows,
        row_markers,
        index_entries,
        vector_index_keys,
        sequences,
        passthrough_kv,
        hist_gen_kinds,
    })
}

fn resolve_marker_pk(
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

pub(super) fn resolve_index_cols(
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
            super::verify::hash_values_bit_exact(&r.values, &mut h);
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

pub(super) fn check_branch_id(s: &str) -> Result<BranchId, MaintenanceError> {
    BranchId::parse(s).map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))
}
