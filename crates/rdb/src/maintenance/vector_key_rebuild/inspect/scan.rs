//! Quiescence checks, centralized key-tag traversal/codec, and bounded streaming snapshot scan.

use super::{CatalogPin, ExitCode, MaintenanceError, ScopeKind, hex_bytes};
use crate::storage::{branch_io::RDB_COMMIT_SEQ_KEY, keys::RDB_NS_PREFIX};
use branch::keys as bkeys;
use contracts::{branch::BranchId, slab::release_intent::RDB_VECTOR_PREFIX};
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
const SLAB_PENDING_ROW_PREFIX: &[u8] = b"\x80repl/slab/pending-row/v1/";
const TABLE_RELEASE_PREFIX: &[u8] = contracts::slab::acquisition::row::RELEASE;
const POOL_KV_PREFIX: &[u8] = b"KV01";

/// Tracks peak scratch memory accumulated during inspection/rebuild independently
/// of the final destination store image file size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::maintenance::vector_key_rebuild) struct ScratchTracker {
    current: u64,
    peak: u64,
}

impl ScratchTracker {
    pub(in crate::maintenance::vector_key_rebuild) fn add(&mut self, bytes: u64) {
        self.current = self.current.saturating_add(bytes);
        self.peak = self.peak.max(self.current);
    }

    pub(in crate::maintenance::vector_key_rebuild) fn sub(&mut self, bytes: u64) {
        self.current = self.current.saturating_sub(bytes);
    }

    pub(in crate::maintenance::vector_key_rebuild) const fn peak(&self) -> u64 {
        self.peak
    }
}

/// Canonical parsed representation of an RDB namespace user key (`\x83rdb/<tag>...`).
pub(in crate::maintenance::vector_key_rebuild) enum RdbUserKey<'a> {
    Row {
        root_db_id: u32,
        table_oid: u32,
        pk: &'a [u8],
    },
    Index {
        root_db_id: u32,
        table_oid: u32,
    },
    Sequence,
}

/// Single owner for parsing `\x83rdb/<tag>...` key tags and header fields.
pub(in crate::maintenance::vector_key_rebuild) fn parse_rdb_user_key(
    key: &[u8],
) -> Result<Option<RdbUserKey<'_>>, MaintenanceError> {
    let Some(rest) = key.strip_prefix(RDB_NS_PREFIX) else {
        return Ok(None);
    };
    let Some((&tag, tail)) = rest.split_first() else {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            "truncated RDB namespace key",
        ));
    };
    match tag {
        b'r' => {
            let (root_db_id, table_oid, pk) = parse_db_table(tail, "row")?;
            Ok(Some(RdbUserKey::Row {
                root_db_id,
                table_oid,
                pk,
            }))
        }
        b'i' => {
            let (root_db_id, table_oid, rest) = parse_db_table(tail, "index")?;
            if rest.len() < 4 {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    "corrupt RDB index key length",
                ));
            }
            Ok(Some(RdbUserKey::Index {
                root_db_id,
                table_oid,
            }))
        }
        b'q' => Ok(Some(RdbUserKey::Sequence)),
        _ => Ok(None),
    }
}

fn parse_db_table<'a>(
    tail: &'a [u8],
    kind: &str,
) -> Result<(u32, u32, &'a [u8]), MaintenanceError> {
    if tail.len() < 8 {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            format!("corrupt RDB {kind} key length"),
        ));
    }
    let root_db_id =
        u32::from_be_bytes(tail[0..4].try_into().map_err(|_| {
            MaintenanceError::new(ExitCode::SourceUnsafe, format!("bad {kind} db_id"))
        })?);
    let table_oid = u32::from_be_bytes(tail[4..8].try_into().map_err(|_| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("bad {kind} table_oid"))
    })?);
    Ok((root_db_id, table_oid, &tail[8..]))
}

pub(in crate::maintenance::vector_key_rebuild) fn parse_branch_id(
    s: &str,
) -> Result<BranchId, MaintenanceError> {
    BranchId::parse(s).map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))
}

/// Canonical owner KV key under which `BOUND` TOAST incarnations are validated by
/// `storage::branch_io::{ops, preflight}` (`user_key` for Main/MainHist,
/// `branch_overlay_key(branch, user_key)` for Branch/BranchHist).
pub(in crate::maintenance::vector_key_rebuild) fn scoped_toast_owner_key(
    scope: &ScopeKind,
    user_key: &[u8],
) -> Result<Vec<u8>, MaintenanceError> {
    match scope {
        ScopeKind::Main | ScopeKind::MainHist(_) => Ok(user_key.to_vec()),
        ScopeKind::Branch(b) | ScopeKind::BranchHist(b, _) => {
            let bid = parse_branch_id(b)?;
            bkeys::branch_overlay_key(&bid, user_key)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))
        }
    }
}

/// Encode a live payload under its physical KV scope key.
pub(in crate::maintenance::vector_key_rebuild) fn encode_scoped_live(
    scope: &ScopeKind,
    user_key: &[u8],
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    match scope {
        ScopeKind::Main => Ok((user_key.to_vec(), payload.to_vec())),
        ScopeKind::Branch(b) => {
            let bid = parse_branch_id(b)?;
            let k = bkeys::branch_overlay_key(&bid, user_key)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            let v = bkeys::encode_live_value(payload)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, v))
        }
        ScopeKind::MainHist(write_gen) => {
            let k = bkeys::branch_hist_key(user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            let v = bkeys::encode_live_value(payload)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, v))
        }
        ScopeKind::BranchHist(b, write_gen) => {
            let bid = parse_branch_id(b)?;
            let k = bkeys::branch_ohist_key(&bid, user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            let v = bkeys::encode_live_value(payload)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, v))
        }
    }
}

/// Encode a tombstone or `Absent` marker under its physical KV scope key.
pub(in crate::maintenance::vector_key_rebuild) fn encode_scoped_marker(
    scope: &ScopeKind,
    user_key: &[u8],
    absent: bool,
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    let val = if absent {
        bkeys::encode_absent().to_vec()
    } else {
        bkeys::encode_tombstone().to_vec()
    };
    match scope {
        ScopeKind::Main => Err(MaintenanceError::new(
            ExitCode::Internal,
            "unexpected tombstone/absent marker in Main scope",
        )),
        ScopeKind::Branch(b) => {
            let bid = parse_branch_id(b)?;
            let k = bkeys::branch_overlay_key(&bid, user_key)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, val))
        }
        ScopeKind::MainHist(write_gen) => {
            let k = bkeys::branch_hist_key(user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, val))
        }
        ScopeKind::BranchHist(b, write_gen) => {
            let bid = parse_branch_id(b)?;
            let k = bkeys::branch_ohist_key(&bid, user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, val))
        }
    }
}

pub(in crate::maintenance::vector_key_rebuild) enum RawOverlayValue {
    Live(Vec<u8>),
    Tombstone,
    Absent,
}

pub(in crate::maintenance::vector_key_rebuild) struct RawRowEntry {
    pub(super) scope: ScopeKind,
    pub(super) root_db_id: u32,
    pub(super) table_oid: u32,
    pub(super) stored_pk: Vec<u8>,
    pub(super) payload: RawOverlayValue,
}

pub(in crate::maintenance::vector_key_rebuild) struct RawIndexEntry {
    pub(super) scope: ScopeKind,
    pub(super) root_db_id: u32,
    pub(super) table_oid: u32,
    pub(super) full_user_key: Vec<u8>,
    pub(super) payload: RawOverlayValue,
}

pub(super) struct ScanResult {
    pub(super) raw_rows: Vec<RawRowEntry>,
    pub(super) raw_indexes: Vec<RawIndexEntry>,
    pub(super) sequences: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) passthrough_kv: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) hist_gen_kinds: BTreeMap<(u64, Vec<u8>), bkeys::HistoryChangeKind>,
    pub(super) vector_index_keys: BTreeSet<(u32, u32)>,
    pub(super) vector_records_count: u64,
    pub(super) branches_seen: BTreeSet<String>,
    pub(super) raw_bytes_scanned: u64,
    pub(super) saw_acquisition_ledger: bool,
    pub(super) scratch: ScratchTracker,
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

/// Verify quiescence invariants before scanning rows.
pub(super) fn check_quiescence(snap: &Snapshot) -> Result<(), MaintenanceError> {
    branch::require_ordered_history(snap).map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("history format: {e}"))
    })?;
    for (prefix, what) in [
        (RDB_CLONES_PREFIX, "clone intent"),
        (RDB_DROPS_PREFIX, "drop checkpoint"),
        (bkeys::MERGE_PROGRESS, "branch merge"),
        (RELEASE_INTENT_PREFIX, "slab release intent"),
        (SLAB_PENDING_ROW_PREFIX, "pending slab row acquisition"),
        (RDB_OUTBOX_CLAIM_PREFIX, "outbox claim"),
    ] {
        check_no_pending_prefix(snap, prefix, what)?;
    }
    Ok(())
}

fn is_pool_host_key(key: &[u8]) -> bool {
    key.starts_with(POOL_KV_PREFIX)
        || key.starts_with(b"\x80pool/format")
        || key.starts_with(b"\x80pool/shared-approval-instance")
        || key.starts_with(b"\x80pool/blob/v1/")
        || key.starts_with(b"\x80pool/retire/release/v1/")
        || key.starts_with(b"\x80volume/")
        || key.starts_with(ACQUISITION_PREFIX)
        || key.starts_with(SLAB_OWNER_PREFIX)
}

fn is_known_passthrough(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(RDB_TS_PREFIX)
        || key.starts_with(RDB_OUTBOX_PREFIX)
        || key == RDB_COMMIT_SEQ_KEY
        || key.starts_with(TABLE_RELEASE_PREFIX)
        || (bkeys::is_internal_branch_key(key)
            && !key.starts_with(bkeys::OVERLAY)
            && !key.starts_with(bkeys::HIST)
            && !key.starts_with(bkeys::OHIST)
            && !key.starts_with(bkeys::HIST_GEN))
}

fn push_scoped_rdb_entry(
    out: &mut ScanResult,
    scope: ScopeKind,
    user_key: &[u8],
    payload: RawOverlayValue,
    raw_k: Vec<u8>,
    raw_v: Vec<u8>,
) -> Result<(), MaintenanceError> {
    match parse_rdb_user_key(user_key)? {
        Some(RdbUserKey::Row {
            root_db_id,
            table_oid,
            pk,
        }) => {
            out.raw_rows.push(RawRowEntry {
                scope,
                root_db_id,
                table_oid,
                stored_pk: pk.to_vec(),
                payload,
            });
        }
        Some(RdbUserKey::Index {
            root_db_id,
            table_oid,
        }) => {
            out.raw_indexes.push(RawIndexEntry {
                scope,
                root_db_id,
                table_oid,
                full_user_key: user_key.to_vec(),
                payload,
            });
        }
        Some(RdbUserKey::Sequence) | None => {
            out.passthrough_kv.push((raw_k, raw_v));
        }
    }
    Ok(())
}

fn decode_overlay(v: &[u8]) -> Result<RawOverlayValue, MaintenanceError> {
    match bkeys::decode_overlay_value(v)
        .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?
    {
        bkeys::OverlayEntry::Live(raw) => Ok(RawOverlayValue::Live(raw.to_vec())),
        bkeys::OverlayEntry::Tombstone => Ok(RawOverlayValue::Tombstone),
    }
}

fn decode_ohist(v: &[u8]) -> Result<RawOverlayValue, MaintenanceError> {
    match bkeys::decode_overlay_history_value(v)
        .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?
    {
        bkeys::OverlayHistoryEntry::Live(raw) => Ok(RawOverlayValue::Live(raw.to_vec())),
        bkeys::OverlayHistoryEntry::Tombstone => Ok(RawOverlayValue::Tombstone),
        bkeys::OverlayHistoryEntry::Absent => Ok(RawOverlayValue::Absent),
    }
}

fn classify_entry(
    out: &mut ScanResult,
    vec_catalog: &BTreeMap<(u32, u32), &crate::catalog::IndexMeta>,
    k: Vec<u8>,
    v: Vec<u8>,
) -> Result<(), MaintenanceError> {
    if k.starts_with(ACQUISITION_PREFIX) {
        out.saw_acquisition_ledger = true;
    }
    if let Some(parsed) = parse_rdb_user_key(&k)? {
        match parsed {
            RdbUserKey::Row {
                root_db_id,
                table_oid,
                pk,
            } => {
                out.raw_rows.push(RawRowEntry {
                    scope: ScopeKind::Main,
                    root_db_id,
                    table_oid,
                    stored_pk: pk.to_vec(),
                    payload: RawOverlayValue::Live(v),
                });
            }
            RdbUserKey::Index {
                root_db_id,
                table_oid,
            } => {
                out.raw_indexes.push(RawIndexEntry {
                    scope: ScopeKind::Main,
                    root_db_id,
                    table_oid,
                    full_user_key: k,
                    payload: RawOverlayValue::Live(v),
                });
            }
            RdbUserKey::Sequence => out.sequences.push((k, v)),
        }
        return Ok(());
    }

    if let Some(rest) = k.strip_prefix(RDB_VECTOR_PREFIX) {
        classify_vector_key(out, vec_catalog, rest)?;
        return Ok(());
    }
    if k.starts_with(bkeys::OVERLAY) {
        let (bid, uk) = bkeys::decode_branch_overlay_key(&k)
            .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
        let bid_s = bid.to_string();
        out.branches_seen.insert(bid_s.clone());
        let payload = decode_overlay(&v)?;
        let uk_owned = uk.to_vec();
        return push_scoped_rdb_entry(out, ScopeKind::Branch(bid_s), &uk_owned, payload, k, v);
    }
    if k.starts_with(bkeys::HIST) {
        let (uk, write_gen) = bkeys::decode_branch_hist_key(&k)
            .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
        let payload = decode_overlay(&v)?;
        return push_scoped_rdb_entry(out, ScopeKind::MainHist(write_gen), &uk, payload, k, v);
    }
    if k.starts_with(bkeys::OHIST) {
        let (bid, uk, write_gen) = bkeys::decode_branch_ohist_key(&k)
            .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
        let bid_s = bid.to_string();
        out.branches_seen.insert(bid_s.clone());
        let payload = decode_ohist(&v)?;
        return push_scoped_rdb_entry(
            out,
            ScopeKind::BranchHist(bid_s, write_gen),
            &uk,
            payload,
            k,
            v,
        );
    }
    if k.starts_with(bkeys::HIST_GEN) {
        let (write_gen, uk) = bkeys::decode_branch_hist_gen_key(&k)
            .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
        let kind = bkeys::decode_history_change_kind(&v)
            .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))?;
        if matches!(
            parse_rdb_user_key(uk)?,
            Some(RdbUserKey::Row { .. } | RdbUserKey::Index { .. })
        ) {
            out.hist_gen_kinds.insert((write_gen, uk.to_vec()), kind);
        } else {
            out.passthrough_kv.push((k, v));
        }
        return Ok(());
    }
    if is_known_passthrough(&k) {
        out.passthrough_kv.push((k, v));
        return Ok(());
    }
    if is_pool_host_key(&k) {
        // Host Pool metadata and per-store slab ledger state belong to each individual image
        // (never copy foreign acquisition receipts or overwrite destination slab-owner metadata).
        return Ok(());
    }
    Err(MaintenanceError::new(
        ExitCode::SourceUnsafe,
        format!(
            "unknown key prefix in source store (coverage incomplete): 0x{}",
            hex_bytes(&k[..k.len().min(16)])
        ),
    ))
}

fn classify_vector_key(
    out: &mut ScanResult,
    vec_catalog: &BTreeMap<(u32, u32), &crate::catalog::IndexMeta>,
    rest: &[u8],
) -> Result<(), MaintenanceError> {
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
    out.vector_index_keys.insert((db_id, index_oid));
    if subtag == b'k' {
        out.vector_records_count = out.vector_records_count.saturating_add(1);
    }
    Ok(())
}

/// Stream the snapshot page-by-page without collecting an unbounded intermediate vector,
/// enforcing `max_raw_bytes` BEFORE hydration.
pub(super) fn scan_snapshot_bounded(
    snap: &Snapshot,
    catalog_pin: &CatalogPin,
    max_raw_bytes: u64,
) -> Result<ScanResult, MaintenanceError> {
    let vec_catalog = catalog_pin.vector_index_map();
    let mut out = ScanResult {
        raw_rows: Vec::new(),
        raw_indexes: Vec::new(),
        sequences: Vec::new(),
        passthrough_kv: Vec::new(),
        hist_gen_kinds: BTreeMap::new(),
        vector_index_keys: BTreeSet::new(),
        vector_records_count: 0,
        branches_seen: BTreeSet::new(),
        raw_bytes_scanned: 0,
        saw_acquisition_ledger: false,
        scratch: ScratchTracker::default(),
    };
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan(cursor.as_deref(), SCAN_PAGE).map_err(|e| {
            MaintenanceError::new(ExitCode::SourceUnsafe, format!("scan store: {e}"))
        })?;
        if page.entries.is_empty() {
            break;
        }
        let next = page.next_cursor.clone();
        for (k, v) in &page.entries {
            let entry_bytes = (k.len() + v.len()) as u64;
            out.raw_bytes_scanned = out.raw_bytes_scanned.saturating_add(entry_bytes);
            if out.raw_bytes_scanned > max_raw_bytes {
                return Err(MaintenanceError::new(
                    ExitCode::DiskExhausted,
                    format!(
                        "source scan exceeded raw accumulation bound ({} > {max_raw_bytes} bytes)",
                        out.raw_bytes_scanned
                    ),
                ));
            }
            out.scratch.add(entry_bytes);
            classify_entry(&mut out, &vec_catalog, k.clone(), v.clone())?;
        }
        if next.is_none() {
            break;
        }
        cursor = next;
    }
    for db in &catalog_pin.databases {
        if let Some(bid) = &db.branch_id {
            out.branches_seen.insert(bid.clone());
        }
    }
    Ok(out)
}
