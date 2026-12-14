#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for `\x82branch*` and `\x82br/` COW keyspace encodings.

use bytes::Bytes;
pub use contracts::branch_cow::{
    FORK_TS, FORK_WRITE_TS, HIST_GEN, HistoryChangeKind, LEGACY_HIST, LEGACY_OHIST,
    branch_hist_gen_key, branch_hist_key, branch_hist_pair_keys, branch_hist_prefix,
    decode_history_change_kind, history_bound, history_namespace, history_prefix,
};
use contracts::{
    branch::{BranchId, BranchRef},
    branch_cow::{
        BRANCH_ANCHOR_PREFIX, BRANCH_HIST_PREFIX, BRANCH_MAIN_LAST_GEN, BRANCH_META_PREFIX,
        BRANCH_OHIST_PREFIX, BRANCH_OVERLAY_PREFIX, BRANCH_PIN_PREFIX, BRANCH_STATE_PREFIX,
        BRANCH_TS_PREFIX,
    },
};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, MutexGuard};
use volume::Value;

/// Catalog metadata key prefix: `\x82branch/<branch_id>`.
pub const META: &[u8] = BRANCH_META_PREFIX;
/// Active generation pin prefix: `\x82branch_pin/<gen_u64_be>/<branch_id>`.
pub const PIN: &[u8] = BRANCH_PIN_PREFIX;
/// Timestamp-to-generation index prefix: `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub const TS: &[u8] = BRANCH_TS_PREFIX;
/// Per-branch overlay key prefix: `\x82br/<branch_id>\0<user_key>`.
pub const OVERLAY: &[u8] = BRANCH_OVERLAY_PREFIX;
/// Historical COW pre-image prefix for time-travel reads: `\x82branch_hi2/<escaped_key>\0\0<gen_u64_be>`.
pub const HIST: &[u8] = BRANCH_HIST_PREFIX;
/// Metadata prefix for the generation-ordered branch history change index (`ready` marker & backfill cursor).
pub const HIST_GEN_META: &[u8] = b"\x82branch_hgen_meta/";
// Pruning permanently invalidates earlier cuts, even if the change index
// is dropped and rebuilt. Keep its per-owner floors outside index metadata.
pub const POOL_FLOOR: &[u8] = b"\x82branch_floor/pool";
pub const TABLE_FLOOR: &[u8] = b"\x82branch_floor/table";
pub const RDB_FLOOR: &[u8] = b"\x82branch_floor/rdb";

pub(crate) const HISTORY_FLOORS: [&[u8]; 3] = [POOL_FLOOR, TABLE_FLOOR, RDB_FLOOR];

pub fn history_floor(snap: &volume::Snapshot, key: &[u8]) -> Result<u64> {
    Ok(snap
        .get_with(key, model::binary::read_u64_be)?
        .unwrap_or_default())
}

/// Durable format-ready marker written once `\x82branch_hgen/` covers all retained `\x82branch_hi2/`.
pub const HIST_GEN_MARKER: &[u8] = b"\x82branch_hgen_meta/ready";
/// Durable resumable backfill cursor pointing to the last indexed `\x82branch_hi2/` key.
pub const HIST_GEN_CURSOR: &[u8] = b"\x82branch_hgen_meta/cursor";
/// Current on-disk format version stored in [`HIST_GEN_MARKER`].
pub const HIST_GEN_FORMAT_VERSION: u16 = 1;
/// Encoded marker bytes for [`HIST_GEN_FORMAT_VERSION`].
pub const HIST_GEN_MARKER_VALUE: [u8; 2] = HIST_GEN_FORMAT_VERSION.to_be_bytes();
/// Historical COW pre-image prefix for parent branch overlays: `\x82branch_oh2/<branch_id>\0<escaped_key>\0\0<gen_u64_be>`.
pub const OHIST: &[u8] = BRANCH_OHIST_PREFIX;
/// Per-branch internal state prefix: `\x82branch_state/<branch_id>`.
pub const STATE: &[u8] = BRANCH_STATE_PREFIX;
/// Durable shard snapshot anchor & incarnation fence prefix: `\x82branch_anchor/<stack_id>`.
pub const ANCHOR: &[u8] = BRANCH_ANCHOR_PREFIX;
/// Resumable merge progress checkpoint prefix: `\x82branch_merge/<merge_id>`.
pub const MERGE_PROGRESS: &[u8] = b"\x82branch_merge/";
/// Main trunk mutation tracker key.
pub const MAIN_LAST_GEN: &[u8] = BRANCH_MAIN_LAST_GEN;

/// Number of striped lock shards for per-branch overlay serialization.
pub const BRANCH_LOCK_SHARDS: usize = 64;
static CATALOG_LOCK: Mutex<()> = Mutex::new(());
static OVERLAY_LOCKS: [CachePadded<Mutex<()>>; BRANCH_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; BRANCH_LOCK_SHARDS];
static MERGE_LOCKS: [CachePadded<Mutex<()>>; BRANCH_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; BRANCH_LOCK_SHARDS];

/// Lifecycle mutations take catalog before overlay. Service writes take overlay before table.
pub fn lock_catalog() -> MutexGuard<'static, ()> {
    CATALOG_LOCK.lock()
}

pub fn lock_overlay(branch_id: &BranchId) -> MutexGuard<'static, ()> {
    OVERLAY_LOCKS[branch_lock_shard(branch_id)].lock()
}

/// Serializes a merge identifier for the entire invocation, independently of catalog/overlay locks.
pub fn lock_merge(merge_id: &str) -> MutexGuard<'static, ()> {
    MERGE_LOCKS[lock_shard(merge_id.as_bytes())].lock()
}

/// Map `branch_id` to a deterministic 64-shard overlay lock index (`0..BRANCH_LOCK_SHARDS`).
#[inline]
pub fn branch_lock_shard(branch_id: &BranchId) -> usize {
    lock_shard(branch_id.as_bytes())
}

fn lock_shard(bytes: &[u8]) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (BRANCH_LOCK_SHARDS - 1)
}

/// Overlay tombstone marker byte (`0x00`).
pub const OVERLAY_TOMBSTONE: u8 = contracts::branch_cow::OVERLAY_TOMBSTONE;
/// Overlay live payload marker byte (`0x01 || value`).
pub const OVERLAY_LIVE: u8 = contracts::branch_cow::OVERLAY_LIVE;
/// Overlay-history absent marker byte (`0x02`: key was not in the parent overlay at cutoff).
pub const OVERLAY_ABSENT: u8 = contracts::branch_cow::OVERLAY_ABSENT;

/// Decoded branch overlay or historical pre-image entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayEntry<'a> {
    Live(&'a [u8]),
    Tombstone,
}

/// Decoded parent-overlay pre-image entry, distinguishing tombstones from absent keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayHistoryEntry<'a> {
    Live(&'a [u8]),
    Tombstone,
    Absent,
}

/// Returns `true` if `key` belongs to internal branch catalog/overlay metadata.
pub fn is_internal_branch_key(key: &[u8]) -> bool {
    key.starts_with(META)
        || key.starts_with(PIN)
        || key.starts_with(TS)
        || key.starts_with(FORK_TS)
        || key.starts_with(FORK_WRITE_TS)
        || key.starts_with(contracts::branch_cow::pins::PREFIX)
        || key.starts_with(contracts::branch_cow::pins::RETIRE_FENCE_PREFIX)
        || key.starts_with(OVERLAY)
        || key.starts_with(LEGACY_HIST)
        || key.starts_with(LEGACY_OHIST)
        || key.starts_with(HIST)
        || key.starts_with(HIST_GEN)
        || key.starts_with(HIST_GEN_META)
        || key.starts_with(OHIST)
        || key.starts_with(STATE)
        || key.starts_with(ANCHOR)
        || key.starts_with(MERGE_PROGRESS)
        || HISTORY_FLOORS.contains(&key)
        || key == MAIN_LAST_GEN
}

/// Encode shard snapshot anchor key: `\x82branch_anchor/<stack_id>`.
pub fn branch_anchor_key(stack_id: &str) -> Vec<u8> {
    contracts::branch_cow::branch_anchor_key(stack_id)
}

/// Computes the exclusive lexicographical upper bound for all keys starting with `prefix`.
pub use model::binary::prefix_end;

/// Encode a live overlay value (`0x01 || value`).
pub fn encode_live_value(value: &[u8]) -> Result<Vec<u8>> {
    contracts::branch_cow::encode_live_overlay_value(value, volume::tree::MAX_VALUE_BYTES)
}

/// Encode a tombstone overlay value (`[0x00]`).
pub const fn encode_tombstone() -> [u8; 1] {
    [OVERLAY_TOMBSTONE]
}

/// Encode an overlay-history absent pre-image (`[0x02]`).
pub const fn encode_absent() -> [u8; 1] {
    [OVERLAY_ABSENT]
}

/// Decode an overlay value into [`OverlayEntry`].
pub fn decode_overlay_value(raw: &[u8]) -> Result<OverlayEntry<'_>> {
    match decode_overlay_history_value(raw)? {
        OverlayHistoryEntry::Live(rest) => Ok(OverlayEntry::Live(rest)),
        OverlayHistoryEntry::Tombstone => Ok(OverlayEntry::Tombstone),
        OverlayHistoryEntry::Absent => {
            Err(Error::Corruption("unknown branch overlay entry tag".into()))
        }
    }
}

/// Decode a parent-overlay pre-image value into [`OverlayHistoryEntry`].
pub fn decode_overlay_history_value(raw: &[u8]) -> Result<OverlayHistoryEntry<'_>> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(Error::Corruption("empty branch overlay value".into()));
    };
    match tag {
        OVERLAY_TOMBSTONE => {
            if !rest.is_empty() {
                return Err(Error::Corruption(
                    "invalid branch tombstone payload length".into(),
                ));
            }
            Ok(OverlayHistoryEntry::Tombstone)
        }
        OVERLAY_LIVE => Ok(OverlayHistoryEntry::Live(rest)),
        OVERLAY_ABSENT => {
            if !rest.is_empty() {
                return Err(Error::Corruption(
                    "invalid branch absent payload length".into(),
                ));
            }
            Ok(OverlayHistoryEntry::Absent)
        }
        _ => Err(Error::Corruption("unknown branch overlay entry tag".into())),
    }
}

/// Validate and slice an owned [`volume::Value`] overlay entry into zero-copy [`Bytes`].
pub fn decode_overlay_value_owner(raw: Value) -> Result<Option<Bytes>> {
    match decode_overlay_value(&raw)? {
        OverlayEntry::Live(_) => Ok(Some(Bytes::from_owner(raw).slice(1..))),
        OverlayEntry::Tombstone => Ok(None),
    }
}

/// Encode resumable merge progress key: `\x82branch_merge/<merge_id>`.
pub fn branch_merge_key(merge_id: &str) -> Result<Vec<u8>> {
    contracts::branch::validate_merge_id(merge_id)?;
    let mut key = Vec::with_capacity(MERGE_PROGRESS.len() + merge_id.len());
    key.extend_from_slice(MERGE_PROGRESS);
    key.extend_from_slice(merge_id.as_bytes());
    Ok(key)
}

/// Per-incarnation merge binding; the NUL discriminator cannot occur in a validated merge ID.
pub fn branch_merge_binding_key(branch_id: &BranchId) -> Vec<u8> {
    [MERGE_PROGRESS, b"\0", branch_id.as_bytes()].concat()
}

/// Encode catalog metadata key: `\x82branch/<branch_id>`.
pub fn branch_meta_key(branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(META.len() + branch_id.as_bytes().len());
    key.extend_from_slice(META);
    key.extend_from_slice(branch_id.as_bytes());
    key
}

/// Encode internal state key: `\x82branch_state/<branch_id>`.
pub fn branch_state_key(branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(STATE.len() + branch_id.as_bytes().len());
    key.extend_from_slice(STATE);
    key.extend_from_slice(branch_id.as_bytes());
    key
}

/// Encode generation pin key: `\x82branch_pin/<gen_u64_be>/<branch_id>`.
pub fn branch_pin_key(generation: u64, branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(PIN.len() + 8 + 1 + branch_id.as_bytes().len());
    key.extend_from_slice(PIN);
    key.extend_from_slice(&generation.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(branch_id.as_bytes());
    key
}

/// Decode `\x82branch_pin/<gen_u64_be>/<branch_id>`.
pub fn decode_branch_pin_key(key: &[u8]) -> Result<(u64, BranchId)> {
    let rest = key
        .strip_prefix(PIN)
        .filter(|r| r.len() >= 10 && r[8] == b'/')
        .ok_or_else(|| Error::Corruption("invalid branch pin key".into()))?;
    let generation = model::binary::read_u64_be(&rest[..8])?;
    let id_str = std::str::from_utf8(&rest[9..])
        .map_err(|_| Error::Corruption("non-UTF8 branch_id in pin key".into()))?;
    let branch_id = BranchId::parse(id_str)
        .map_err(|_| Error::Corruption("invalid branch_id in pin key".into()))?;
    Ok((generation, branch_id))
}

/// Encode timestamp-to-generation index key: `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub fn branch_ts_key(timestamp_ms: u64, generation: u64) -> [u8; 27] {
    contracts::branch_cow::branch_ts_key(timestamp_ms, generation)
}

/// Exclusive upper bound key for `scan_reverse` at `timestamp_ms`.
pub fn branch_ts_upper_bound(timestamp_ms: u64) -> [u8; 28] {
    let mut key = [0u8; 28];
    key[..27].copy_from_slice(&branch_ts_key(timestamp_ms, u64::MAX));
    key[27] = 0x00;
    key
}

/// Decode `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub fn decode_branch_ts_key(key: &[u8]) -> Result<(u64, u64)> {
    decode_cut(key, TS)
}

pub(crate) fn decode_fork_write_timestamp_key(key: &[u8]) -> Result<(u64, u64)> {
    decode_cut(key, FORK_WRITE_TS)
}

fn decode_cut(key: &[u8], prefix: &[u8]) -> Result<(u64, u64)> {
    let rest = key
        .strip_prefix(prefix)
        .filter(|r| r.len() == 16)
        .ok_or_else(|| Error::Corruption("invalid branch timestamp key".into()))?;
    decode_timestamp(rest)
}

fn decode_timestamp(rest: &[u8]) -> Result<(u64, u64)> {
    let ts = model::binary::read_u64_be(&rest[..8])?;
    let gen_num = model::binary::read_u64_be(&rest[8..])?;
    Ok((ts, gen_num))
}

/// Include the branch id so equal timestamp/generation pairs can be deleted independently.
pub fn fork_timestamp_key(fork: &BranchRef) -> Vec<u8> {
    [
        FORK_TS,
        &fork.base_timestamp_ms.to_be_bytes(),
        &fork.base_generation.to_be_bytes(),
        fork.branch_id.as_bytes(),
    ]
    .concat()
}

pub(crate) fn timestamp_upper_bound(prefix: &[u8], ts: u64) -> Result<Vec<u8>> {
    prefix_end(&[prefix, &ts.to_be_bytes()].concat())
        .ok_or_else(|| Error::corruption("invalid timestamp bound"))
}

pub(crate) fn decode_fork_timestamp_key(key: &[u8]) -> Result<(u64, u64)> {
    let rest = key
        .strip_prefix(FORK_TS)
        .filter(|r| r.len() > 16)
        .ok_or_else(|| Error::corruption("invalid fork timestamp key"))?;
    let id = std::str::from_utf8(&rest[16..]).map_err(|_| Error::corruption("non-UTF8 fork id"))?;
    BranchId::validate_str(id).map_err(|_| Error::corruption("invalid fork id"))?;
    decode_timestamp(&rest[..16])
}

/// Prefix for all overlay keys belonging to `branch_id`: `\x82br/<branch_id>\0`.
///
/// Using `\0` as delimiter guarantees prefix-free isolation even when `branch_id` contains `/`.
pub fn branch_overlay_prefix(branch_id: &BranchId) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(OVERLAY.len() + branch_id.as_bytes().len() + 1);
    prefix.extend_from_slice(OVERLAY);
    prefix.extend_from_slice(branch_id.as_bytes());
    prefix.push(0);
    prefix
}

/// Full overlay key: `\x82br/<branch_id>\0<user_key>`.
pub fn branch_overlay_key(branch_id: &BranchId, user_key: &[u8]) -> Result<Vec<u8>> {
    let prefix_len = OVERLAY.len() + branch_id.as_bytes().len() + 1;
    let total = prefix_len
        .checked_add(user_key.len())
        .filter(|&len| len <= volume::tree::MAX_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch overlay key exceeds tree key limit".into(),
        ))?;
    let mut key = Vec::with_capacity(total);
    key.extend_from_slice(OVERLAY);
    key.extend_from_slice(branch_id.as_bytes());
    key.push(0);
    key.extend_from_slice(user_key);
    Ok(key)
}

/// Decode `\x82br/<branch_id>\0<user_key>` into `(BranchId, user_key)`.
pub fn decode_branch_overlay_key(key: &[u8]) -> Result<(BranchId, &[u8])> {
    let rest = key
        .strip_prefix(OVERLAY)
        .ok_or_else(|| Error::Corruption("invalid branch overlay key prefix".into()))?;
    let sep = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::Corruption("missing delimiter in branch overlay key".into()))?;
    let id_str = std::str::from_utf8(&rest[..sep])
        .map_err(|_| Error::Corruption("non-UTF8 branch_id in overlay key".into()))?;
    let branch_id = BranchId::parse(id_str)
        .map_err(|_| Error::Corruption("invalid branch_id in overlay key".into()))?;
    Ok((branch_id, &rest[sep + 1..]))
}

/// Decode `\x82branch_hi2/<escaped_key>\0\0<write_gen_u64_be>`.
pub fn decode_branch_hist_key(key: &[u8]) -> Result<(Vec<u8>, u64)> {
    let rest = key
        .strip_prefix(HIST)
        .ok_or_else(|| Error::Corruption("invalid branch history key prefix".into()))?;
    decode_hist_suffix(rest)
}

/// Decode `<escaped_key>\0\0<write_gen_u64_be>` after stripping a history prefix.
pub fn decode_hist_suffix(rest: &[u8]) -> Result<(Vec<u8>, u64)> {
    let bad = || Error::corruption("invalid escaped history key");
    let (key, gen_bytes) = rest.split_at(rest.len().checked_sub(8).ok_or_else(bad)?);
    let mut raw = key.strip_suffix(&[0, 0]).ok_or_else(bad)?.iter();
    let mut decoded = Vec::with_capacity(raw.len());
    while let Some(&byte) = raw.next() {
        if byte == 0 && raw.next() != Some(&255) {
            return Err(bad());
        }
        decoded.push(byte);
    }
    Ok((decoded, model::binary::read_u64_be(gen_bytes)?))
}

/// Exclusive seek lower bound for scanning `\x82branch_hgen/` strictly after `base_generation`
/// (i.e. all entries with `generation >= base_generation + 1`).
///
/// Returns `None` when `base_generation == u64::MAX` (no higher generation can exist).
pub fn branch_hist_gen_seek_after(base_generation: u64) -> Option<[u8; 21]> {
    let next_gen = base_generation.checked_add(1)?;
    let mut key = [0u8; 21];
    key[..HIST_GEN.len()].copy_from_slice(HIST_GEN);
    key[HIST_GEN.len()..].copy_from_slice(&next_gen.to_be_bytes());
    Some(key)
}

/// Decode `\x82branch_hgen/<write_gen_u64_be>/<user_key>` into `(write_gen, user_key)`.
pub fn decode_branch_hist_gen_key(key: &[u8]) -> Result<(u64, &[u8])> {
    let rest = key
        .strip_prefix(HIST_GEN)
        .filter(|r| r.len() >= 9 && r[8] == b'/')
        .ok_or_else(|| Error::Corruption("invalid branch history gen-index key".into()))?;
    let write_gen = model::binary::read_u64_be(&rest[..8])?;
    Ok((write_gen, &rest[9..]))
}

pub use crate::change_index::{
    BranchHistoryIndexPending, ChangeEntry, ChangePage, ChangeScanStats,
    branch_history_index_pending, changed_since, changed_since_counted,
    is_branch_history_index_pending, is_history_index_ready, needs_history_index_backfill,
    should_stamp_ready_marker,
};

/// Prefix for all overlay pre-images belonging to `branch_id`: `\x82branch_oh2/<branch_id>\0`.
pub fn branch_ohist_branch_prefix(branch_id: &BranchId) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(OHIST.len() + branch_id.as_bytes().len() + 1);
    prefix.extend_from_slice(OHIST);
    prefix.extend_from_slice(branch_id.as_bytes());
    prefix.push(0);
    prefix
}

/// Prefix for overlay pre-images of `user_key` on `branch_id`:
/// `\x82branch_oh2/<branch_id>\0<escaped_key>\0\0`.
pub fn branch_ohist_prefix(branch_id: &BranchId, user_key: &[u8]) -> Result<Vec<u8>> {
    history_prefix(&branch_ohist_branch_prefix(branch_id), user_key)
}

/// Full parent-overlay pre-image key: `\x82branch_oh2/<branch_id>\0<escaped_key>\0\0<write_gen_u64_be>`.
pub fn branch_ohist_key(branch_id: &BranchId, user_key: &[u8], write_gen: u64) -> Result<Vec<u8>> {
    let mut key = branch_ohist_prefix(branch_id, user_key)?;
    key.extend_from_slice(&write_gen.to_be_bytes());
    Ok(key)
}

/// Decode `\x82branch_oh2/<branch_id>\0<escaped_key>\0\0<write_gen_u64_be>`.
pub fn decode_branch_ohist_key(key: &[u8]) -> Result<(BranchId, Vec<u8>, u64)> {
    let rest = key
        .strip_prefix(OHIST)
        .ok_or_else(|| Error::Corruption("invalid branch overlay history key prefix".into()))?;
    let (branch_id, suffix) = split_overlay_owner(rest)?;
    let (user_key, write_gen) = decode_hist_suffix(suffix)?;
    Ok((branch_id, user_key, write_gen))
}

pub(crate) fn split_overlay_owner(rest: &[u8]) -> Result<(BranchId, &[u8])> {
    let sep = rest.iter().position(|&b| b == 0).ok_or_else(|| {
        Error::Corruption("missing branch delimiter in overlay history key".into())
    })?;
    let id_str = std::str::from_utf8(&rest[..sep])
        .map_err(|_| Error::Corruption("non-UTF8 branch_id in overlay history key".into()))?;
    let branch_id = BranchId::parse(id_str)
        .map_err(|_| Error::Corruption("invalid branch_id in overlay history key".into()))?;
    Ok((branch_id, &rest[sep + 1..]))
}

/// Extract the underlying user key for a versioned or overlay descriptor.
/// Unwrapped keys are not branch values.
pub fn versioned_user_key(key: &[u8]) -> Result<Option<Vec<u8>>> {
    if key.starts_with(HIST) {
        Ok(Some(decode_branch_hist_key(key)?.0))
    } else if key.starts_with(OHIST) {
        Ok(Some(decode_branch_ohist_key(key)?.1))
    } else if key.starts_with(OVERLAY) {
        Ok(Some(decode_branch_overlay_key(key)?.1.to_vec()))
    } else {
        Ok(None)
    }
}

/// Ordinary catalog operations cannot allocate or retire stack slots.
pub fn require_unmanaged(id: &BranchId) -> Result<()> {
    if id.as_str().starts_with("stk/") {
        return Err(Error::conflict("reserved stack member"));
    }
    Ok(())
}

/// A managed member binds its incarnation in the reverse pin row.
pub fn member_key(meta: &BranchRef) -> Vec<u8> {
    use contracts::branch_cow::pins::{HistoryPinKind, owner_key};
    owner_key(
        meta.base_generation,
        HistoryPinKind::Branch,
        &meta.branch_id,
    )
}

const MEMBER_TAG: &[u8] = b"MEM1";

/// Ordinary scoped branches own one dataset. Managed branches also carry
/// a tagged digest, including SQL and global members with no dataset.
pub fn branch_pin_datasets(raw: &[u8]) -> Result<&[u8]> {
    if raw.len() == 8 {
        return Ok(raw);
    }
    if let Some(body) = raw.strip_prefix(MEMBER_TAG)
        && matches!(body.len(), 32 | 40)
    {
        return Ok(&body[32..]);
    }
    Err(Error::corruption("invalid dataset pin ownership"))
}

/// Bind immutable creation facts. Status, overlay size and legacy owner
/// adoption can change without replacing the underlying incarnation.
pub fn member_identity(stack: &str, meta: &BranchRef, datasets: &[u8]) -> Result<Vec<u8>> {
    let mut initial = meta.clone();
    initial.status = contracts::branch::BranchStatus::Active;
    initial.overlay_key_count = 0;
    initial.owner = None;
    let encoded =
        crate::codec::encode_branch_ref(&initial, contracts::branch::BranchFrameFormat::Gjbr02)?;
    let mut hash = blake3::Hasher::new();
    hash.update(stack.as_bytes())
        .update(b"\0")
        .update(&encoded)
        .update(datasets);
    Ok([MEMBER_TAG, hash.finalize().as_bytes(), datasets].concat())
}

pub fn verify_member(snap: &volume::Snapshot, stack: &str, meta: &BranchRef) -> Result<()> {
    if snap.get_with(&member_key(meta), |raw| {
        Ok(raw == member_identity(stack, meta, branch_pin_datasets(raw)?)?)
    })? != Some(true)
    {
        return Err(Error::conflict("stack member incarnation mismatch"));
    }
    Ok(())
}
