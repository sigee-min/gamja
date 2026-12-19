#![forbid(unsafe_code)]
//! Sealed magic-prefixed binary codecs (`WML1`, `WMS1`, `WMO1`), validation,
//! and zero-copy `ExtentPtr` manifest encoding for immutable WORM snapshots.

mod decode;
mod encode;

pub(super) use decode::{
    assemble_and_verify_payload, decode_worm_lock, decode_worm_object_entry,
    decode_worm_snapshot_header, resolve_entry_extents,
};
pub(super) use encode::{
    append_manifest_and_pin_writes, build_and_validate_lock_record, encode_worm_lock,
    encode_worm_objects, resolve_worm_lock_replay, sort_and_validate_objects,
};

use contracts::{
    binary_serde::{LenWidth, WireConfig},
    security_shield::MAX_SHIELD_TEXT_BYTES,
    slab::ExtentPtr,
};
use model::{
    PreparedReceipt,
    binary::{Endian, Magic},
};
use serde::{Deserialize, Serialize};

pub(super) const WORM_LOCK_MAGIC: &[u8; 4] = &Magic::PoolWormLock.as_4();
pub(super) const WORM_LOCK_VERSION: u16 = 1;
pub(super) const WORM_SNAP_MAGIC: &[u8; 4] = &Magic::PoolWormSnapshot.as_4();
pub(super) const WORM_SNAP_VERSION: u16 = 1;
pub(super) const WORM_OBJ_MAGIC: &[u8; 4] = &Magic::PoolWormObject.as_4();
pub(super) const WORM_OBJ_VERSION: u16 = 2;

const MAX_WORM_LOCK_BYTES: usize = 16 * 1024;
const MAX_WORM_SNAP_HEADER_BYTES: usize = 4 * 1024;
const MAX_WORM_OBJ_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORM_OBJECT_KEY_BYTES: usize = 4096;
pub(super) const MAX_INLINE_WORM_EXTENTS: usize = 16_384;

pub(super) const WORM_LOCK_WIRE: WireConfig = WireConfig {
    endian: Endian::Little,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U16,
    max_str_bytes: MAX_SHIELD_TEXT_BYTES,
    max_bytes: MAX_SHIELD_TEXT_BYTES,
    max_seq_len: 0,
    max_depth: 4,
    reject_non_finite_floats: false,
    label: "WORM lock record",
};

pub(super) const WORM_SNAP_WIRE: WireConfig = WireConfig {
    label: "WORM snapshot manifest header",
    ..WORM_LOCK_WIRE
};

pub(super) const WORM_OBJ_WIRE: WireConfig = WireConfig {
    seq_len: LenWidth::U32,
    max_str_bytes: MAX_WORM_OBJECT_KEY_BYTES,
    max_bytes: model::MAX_META_BYTES,
    max_seq_len: MAX_INLINE_WORM_EXTENTS,
    label: "WORM object entry",
    ..WORM_LOCK_WIRE
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WormSnapshotHeader {
    pub(super) lock_id: String,
    pub(super) snapshot_id: String,
    pub(super) object_count: u64,
    pub(super) total_bytes: u64,
    pub(super) manifest_blake3: [u8; 32],
}

impl WormSnapshotHeader {
    pub(super) fn manifest_blake3_hex(&self) -> String {
        model::hex::encode(&self.manifest_blake3)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WormObjectEntry {
    pub(super) dataset_id: u64,
    pub(super) key: String,
    pub(super) generation: u64,
    pub(super) total_bytes: u64,
    pub(super) content_blake3: [u8; 32],
    pub(super) receipt: Option<PreparedReceipt>,
    pub(super) application_metadata: Vec<u8>,
    pub(super) extents_via_receipt: bool,
    pub(super) extents: Vec<ExtentPtr>,
}
