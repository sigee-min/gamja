//! Single Source of Truth (SSOT) for `\x82branch*` COW keyspace constants,
//! shard snapshot anchor keys, and object COW pre-image binary encodings.
//!
//! Shared across `crates/metadata` (L2), `crates/branch` (L3), `crates/objects` (L3),
//! and `crates/pool` (L4) so object publication and branch time-travel reads share
//! one canonical binary contract without cross-layer duplication.

pub mod pins;

use crate::{branch::BRANCH_RECEIPT_MAGIC, validation::validate_object_key_len};
use model::{DatasetId, Error, PreparedReceipt, Result};

/// Catalog metadata key prefix: `\x82branch/<branch_id>`.
pub const BRANCH_META_PREFIX: &[u8] = b"\x82branch/";
/// Active generation pin prefix: `\x82branch_pin/<gen_u64_be>/<branch_id>`.
pub const BRANCH_PIN_PREFIX: &[u8] = b"\x82branch_pin/";
/// Timestamp-to-generation index prefix: `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub const BRANCH_TS_PREFIX: &[u8] = b"\x82branch_ts/";
/// Per-branch overlay key prefix: `\x82br/<branch_id>\0<user_key>`.
pub const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
/// Historical COW pre-image prefix for time-travel reads: `\x82branch_hist/<user_key>\0<gen_u64_be>`.
pub const BRANCH_HIST_PREFIX: &[u8] = b"\x82branch_hist/";
/// Generation-ordered branch history change index prefix: `\x82branch_hgen/<gen_u64_be>/<user_key>`.
pub const HIST_GEN: &[u8] = b"\x82branch_hgen/";
/// Historical COW pre-image prefix for parent branch overlays: `\x82branch_ohist/<branch_id>\0<user_key>\0<gen_u64_be>`.
pub const BRANCH_OHIST_PREFIX: &[u8] = b"\x82branch_ohist/";
/// Per-branch internal state prefix: `\x82branch_state/<branch_id>`.
pub const BRANCH_STATE_PREFIX: &[u8] = b"\x82branch_state/";
/// Durable stack snapshot anchor & incarnation fence prefix: `\x82branch_anchor/<stack_id>`.
pub const BRANCH_ANCHOR_PREFIX: &[u8] = b"\x82branch_anchor/";
/// Main trunk mutation tracker key.
pub const BRANCH_MAIN_LAST_GEN: &[u8] = b"\x82branch_main/last_write_gen";

/// Per-object branch overlay/history key prefix: `\x82obj/<dataset_be8>/<key>`.
pub const BRANCH_OBJ_PREFIX: &[u8] = b"\x82obj/";
/// Magic header for encoded object branch tombstone/non-receipt entries (`GJBO0001`).
pub const BRANCH_OBJ_RECORD_MAGIC: &[u8; 8] = &model::binary::Magic::BranchObjectRecord.as_8();
/// Tag byte for an encoded object deletion/absence marker inside `\x82branch_hist/` or `\x82br/`.
pub const BRANCH_OBJ_TAG_DELETED: u8 = 0;

/// Overlay tombstone marker byte (`0x00`).
pub const OVERLAY_TOMBSTONE: u8 = 0x00;
/// Overlay live payload marker byte (`0x01 || value`).
pub const OVERLAY_LIVE: u8 = 0x01;
/// Overlay-history absent marker byte (`0x02`: key was not in the parent overlay at cutoff).
pub const OVERLAY_ABSENT: u8 = 0x02;

const OBJ_PREFIX_LEN: usize = BRANCH_OBJ_PREFIX.len() + size_of::<u64>() + 1;

fn append_obj_prefix(out: &mut Vec<u8>, dataset: DatasetId) {
    out.extend_from_slice(BRANCH_OBJ_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
}

/// Encode the dataset prefix for object branch keys: `\x82obj/<dataset_be8>/`.
pub fn branch_obj_prefix(dataset: DatasetId) -> Vec<u8> {
    let mut out = Vec::with_capacity(OBJ_PREFIX_LEN);
    append_obj_prefix(&mut out, dataset);
    out
}

/// Encode the canonical object branch key: `\x82obj/<dataset_be8>/<key>`.
pub fn branch_obj_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    validate_object_key_len(key)?;
    let mut out = Vec::with_capacity(OBJ_PREFIX_LEN + key.len());
    append_obj_prefix(&mut out, dataset);
    out.extend_from_slice(key.as_bytes());
    Ok(out)
}

/// Encode timestamp-to-generation index key: `\x82branch_ts/<ts_ms_u64_be><gen_u64_be>`.
pub fn branch_ts_key(timestamp_ms: u64, generation: u64) -> [u8; 27] {
    let mut key = [0u8; 27];
    key[..BRANCH_TS_PREFIX.len()].copy_from_slice(BRANCH_TS_PREFIX);
    key[BRANCH_TS_PREFIX.len()..BRANCH_TS_PREFIX.len() + 8]
        .copy_from_slice(&timestamp_ms.to_be_bytes());
    key[BRANCH_TS_PREFIX.len() + 8..].copy_from_slice(&generation.to_be_bytes());
    key
}

/// Prefix for historical COW pre-images of `user_key`: `\x82branch_hist/<user_key>\0`.
pub fn branch_hist_prefix(user_key: &[u8]) -> Result<Vec<u8>> {
    let total = BRANCH_HIST_PREFIX
        .len()
        .checked_add(user_key.len())
        .and_then(|n| n.checked_add(9))
        .filter(|&len| len <= model::MAX_TREE_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch history key exceeds tree key limit".into(),
        ))?;
    let mut key = Vec::with_capacity(total);
    key.extend_from_slice(BRANCH_HIST_PREFIX);
    key.extend_from_slice(user_key);
    key.push(0);
    Ok(key)
}

/// Full historical pre-image key: `\x82branch_hist/<user_key>\0<write_gen_u64_be>`.
pub fn branch_hist_key(user_key: &[u8], write_gen: u64) -> Result<Vec<u8>> {
    let mut key = branch_hist_prefix(user_key)?;
    key.extend_from_slice(&write_gen.to_be_bytes());
    Ok(key)
}

/// Generation-ordered change-index key: `\x82branch_hgen/<write_gen_u64_be>/<user_key>`.
///
/// Exact byte-length parity with [`branch_hist_key`] (`22 + user_key.len()`), so any `user_key`
/// valid for `_hist` is guaranteed valid for `hist_gen/`.
pub fn branch_hist_gen_key(write_gen: u64, user_key: &[u8]) -> Result<Vec<u8>> {
    let total = HIST_GEN
        .len()
        .checked_add(9)
        .and_then(|n| n.checked_add(user_key.len()))
        .filter(|&len| len <= model::MAX_TREE_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "branch history gen-index key exceeds tree key limit".into(),
        ))?;
    let mut key = Vec::with_capacity(total);
    key.extend_from_slice(HIST_GEN);
    key.extend_from_slice(&write_gen.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(user_key);
    Ok(key)
}

/// Encode both the key-ordered COW pre-image key (`\x82branch_hist/`) and its matching
/// generation-ordered change-index key (`\x82branch_hgen/`) for `(user_key, write_gen)`.
pub fn branch_hist_pair_keys(user_key: &[u8], write_gen: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((
        branch_hist_key(user_key, write_gen)?,
        branch_hist_gen_key(write_gen, user_key)?,
    ))
}

/// Mutation kind recorded in a generation-ordered branch history change index entry (`\x82branch_hgen/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HistoryChangeKind {
    /// Key was inserted or updated at this generation.
    Put = 0x01,
    /// Key was deleted at this generation.
    Delete = 0x02,
}

impl HistoryChangeKind {
    /// Encode as a minimal 1-byte value payload (`[0x01]` for `Put`, `[0x02]` for `Delete`).
    pub const fn encode(self) -> [u8; 1] {
        [self as u8]
    }
}

/// Decode a 1-byte [`HistoryChangeKind`] value payload from `\x82branch_hgen/`.
pub fn decode_history_change_kind(raw: &[u8]) -> Result<HistoryChangeKind> {
    match raw {
        [0x01] => Ok(HistoryChangeKind::Put),
        [0x02] => Ok(HistoryChangeKind::Delete),
        [] => Err(Error::Corruption(
            "empty branch history change index value".into(),
        )),
        [_] => Err(Error::Corruption(
            "unknown branch history change index tag".into(),
        )),
        _ => Err(Error::Corruption(
            "invalid branch history change index value length".into(),
        )),
    }
}

/// Encode a shard snapshot anchor key: `\x82branch_anchor/<stack_id>`.
pub fn branch_anchor_key(stack_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(BRANCH_ANCHOR_PREFIX.len() + stack_id.len());
    out.extend_from_slice(BRANCH_ANCHOR_PREFIX);
    out.extend_from_slice(stack_id.as_bytes());
    out
}

/// Encode a live overlay value (`0x01 || payload`) bounded by `max_value_bytes`.
pub fn encode_live_overlay_value(payload: &[u8], max_value_bytes: usize) -> Result<Vec<u8>> {
    let total = 1usize
        .checked_add(payload.len())
        .filter(|&len| len <= max_value_bytes)
        .ok_or_else(|| {
            Error::InvalidArgument("branch overlay value exceeds tree value limit".into())
        })?;
    let mut out = Vec::with_capacity(total);
    out.push(OVERLAY_LIVE);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode an object branch deletion/absence marker (`GJBO0001 || 0`).
pub fn encode_deleted_object_entry() -> Vec<u8> {
    let mut out = Vec::with_capacity(BRANCH_OBJ_RECORD_MAGIC.len() + 1);
    out.extend_from_slice(BRANCH_OBJ_RECORD_MAGIC);
    out.push(BRANCH_OBJ_TAG_DELETED);
    out
}

/// Encode the metadata suffix of a receipt-backed branch object record.
pub fn encode_receipt_entry_meta(
    modified_secs: Option<u64>,
    application_metadata: &[u8],
) -> Result<Vec<u8>> {
    model::validate_meta(application_metadata)?;
    let mut out = Vec::with_capacity(1 + 8 + 4 + application_metadata.len());
    out.push(u8::from(modified_secs.is_some()));
    out.extend_from_slice(&modified_secs.unwrap_or_default().to_be_bytes());
    out.extend_from_slice(
        &model::binary::checked_u32_len(
            application_metadata.len(),
            "branch receipt application metadata",
        )?
        .to_be_bytes(),
    );
    out.extend_from_slice(application_metadata);
    Ok(out)
}

/// Encode a receipt-backed object pre-image payload (`GJBR0001 || receipt || meta`).
pub fn encode_object_receipt_preimage(
    receipt: &PreparedReceipt,
    application_metadata: &[u8],
) -> Result<Vec<u8>> {
    let meta = encode_receipt_entry_meta(None, application_metadata)?;
    let mut out = Vec::with_capacity(BRANCH_RECEIPT_MAGIC.len() + 8 + 16 + 32 + 8 + meta.len());
    out.extend_from_slice(BRANCH_RECEIPT_MAGIC);
    out.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.content_hash.0);
    out.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
    out.extend_from_slice(&meta);
    Ok(out)
}

/// Encode an object's pre-mutation COW history payload:
/// - `None` (object did not exist before the `main` write) -> encoded deletion marker
/// - `Some((receipt, metadata))` -> receipt + metadata header
pub fn encode_object_preimage_bytes(
    preimage: Option<(&PreparedReceipt, &[u8])>,
) -> Result<Vec<u8>> {
    match preimage {
        None => Ok(encode_deleted_object_entry()),
        Some((receipt, metadata)) => encode_object_receipt_preimage(receipt, metadata),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_prefix_appends_in_place_and_matches_full_key() -> Result<()> {
        for (id, expected) in [
            (0, b"\x82obj/\0\0\0\0\0\0\0\0/"),
            (
                0x0102030405060708,
                b"\x82obj/\x01\x02\x03\x04\x05\x06\x07\x08/",
            ),
            (u64::MAX, b"\x82obj/\xff\xff\xff\xff\xff\xff\xff\xff/"),
        ] {
            let dataset = DatasetId(id);
            let mut buf = Vec::with_capacity(1 + expected.len());
            buf.push(42);
            let ptr = buf.as_ptr();
            append_obj_prefix(&mut buf, dataset);
            assert_eq!(ptr, buf.as_ptr());
            assert_eq!(buf[0], 42);
            assert_eq!(&buf[1..], expected);
            let prefix = branch_obj_prefix(dataset);
            assert_eq!(prefix, expected);
            let key = branch_obj_key(dataset, "a/b")?;
            assert_eq!(key.strip_prefix(prefix.as_slice()), Some(b"a/b".as_slice()));
            assert!(branch_obj_key(dataset, "").is_err());
        }
        Ok(())
    }

    #[test]
    fn receipt_timestamp_preserves_presence_and_width() -> Result<()> {
        for (stamp, header) in [
            (None, b"\0\0\0\0\0\0\0\0\0"),
            (Some(0), b"\x01\0\0\0\0\0\0\0\0"),
            (
                Some(0x0102030405060708),
                b"\x01\x01\x02\x03\x04\x05\x06\x07\x08",
            ),
            (Some(u64::MAX), b"\x01\xff\xff\xff\xff\xff\xff\xff\xff"),
        ] {
            let bytes = encode_receipt_entry_meta(stamp, b"m")?;
            assert_eq!(&bytes[..9], header);
            assert_eq!(&bytes[9..], b"\0\0\0\x01m");
            let mut reader = model::binary::BinaryReader::new(&bytes, "receipt");
            assert_eq!(reader.read_bool()?.then_some(reader.read_u64_be()?), stamp);
        }
        assert!(encode_receipt_entry_meta(None, &vec![0; model::MAX_META_BYTES + 1]).is_err());
        Ok(())
    }
}
