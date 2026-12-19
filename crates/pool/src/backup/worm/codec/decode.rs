#![forbid(unsafe_code)]
//! Fail-closed binary decoding and BLAKE3 chunk verification for WORM backups.

use super::{
    MAX_INLINE_WORM_EXTENTS, MAX_WORM_LOCK_BYTES, MAX_WORM_OBJ_ENTRY_BYTES,
    MAX_WORM_SNAP_HEADER_BYTES, WORM_LOCK_MAGIC, WORM_LOCK_VERSION, WORM_LOCK_WIRE, WORM_OBJ_MAGIC,
    WORM_OBJ_VERSION, WORM_OBJ_WIRE, WORM_SNAP_MAGIC, WORM_SNAP_VERSION, WORM_SNAP_WIRE,
    WormObjectEntry, WormSnapshotHeader,
};
use crate::{
    backup::worm::roots::decode_receipt,
    blob::{format as blob_format, keys as blob_keys},
};
use contracts::{
    binary_serde::{RawBytesOwned, WireInput, decode_prefix, decode_sealed},
    security_shield::{MAX_SHIELD_ID_BYTES, WormLockRecord, WormLockTarget},
    slab::{ExtentPtr, SlabPort},
};
use model::{
    Error, Result,
    binary::{BinaryReader, Endian, open_sealed_frame},
    crypto::ct_eq,
};
use volume::Snapshot;

pub(in crate::backup::worm) fn decode_worm_lock(bytes: &[u8]) -> Result<WormLockRecord> {
    if bytes.len() > MAX_WORM_LOCK_BYTES {
        return Err(Error::Corruption(
            "corrupt WORM lock record: exceeds 16 KiB bound".into(),
        ));
    }
    let (
        lock_id,
        scope,
        snapshot_id,
        branch_id,
        base_generation,
        retain_until_ms,
        sealed_at_ms,
        reason,
        principal_id,
        sealed_by,
    ) = decode_sealed(bytes, WORM_LOCK_MAGIC, WORM_LOCK_VERSION, WORM_LOCK_WIRE)?;
    let record = WormLockRecord {
        lock_id,
        target: WormLockTarget {
            scope,
            snapshot_id,
            branch_id,
            base_generation,
            principal_id,
            reason,
        },
        retain_until_ms,
        sealed_at_ms,
        sealed_by,
    };
    record
        .validate()
        .map_err(|_| Error::Corruption("corrupt WORM lock record fields".into()))?;
    Ok(record)
}

pub(in crate::backup::worm) fn decode_worm_snapshot_header(
    bytes: &[u8],
) -> Result<WormSnapshotHeader> {
    if bytes.len() > MAX_WORM_SNAP_HEADER_BYTES {
        return Err(Error::Corruption(
            "corrupt WORM snapshot manifest header: exceeds 4 KiB bound".into(),
        ));
    }
    let header: WormSnapshotHeader =
        decode_sealed(bytes, WORM_SNAP_MAGIC, WORM_SNAP_VERSION, WORM_SNAP_WIRE)?;
    if header.lock_id.len() > MAX_SHIELD_ID_BYTES || header.snapshot_id.len() > MAX_SHIELD_ID_BYTES
    {
        return Err(Error::Corruption(
            "corrupt WORM snapshot manifest header: id exceeds bound".into(),
        ));
    }
    Ok(header)
}

pub(in crate::backup::worm) fn decode_worm_object_entry(bytes: &[u8]) -> Result<WormObjectEntry> {
    if bytes.len() > MAX_WORM_OBJ_ENTRY_BYTES {
        return Err(Error::Corruption(
            "corrupt WORM object entry: exceeds 4 MiB bound".into(),
        ));
    }
    let reader = open_sealed_frame(
        bytes,
        WORM_OBJ_MAGIC,
        WORM_OBJ_VERSION,
        Endian::Little,
        "WORM object entry",
    )?;
    let mut input = WireInput::from_slice(reader.remaining());
    type ReceiptPair = ([u8; 32], [u8; 32]);
    let (
        dataset_id,
        key,
        generation,
        total_bytes,
        content_blake3,
        raw_receipt,
        RawBytesOwned(application_metadata),
        extents_via_receipt,
    ): (
        u64,
        String,
        u64,
        u64,
        [u8; 32],
        Option<ReceiptPair>,
        RawBytesOwned,
        bool,
    ) = decode_prefix(&mut input, WORM_OBJ_WIRE)?;
    let receipt = raw_receipt
        .map(|(a, b)| {
            let mut raw = [0u8; 64];
            raw[..32].copy_from_slice(&a);
            raw[32..].copy_from_slice(&b);
            decode_receipt(&raw)
        })
        .transpose()?;
    let mut r = BinaryReader::new(
        input
            .remaining_slice()
            .ok_or_else(|| Error::corruption("non-contiguous WORM object entry"))?,
        "WORM object entry",
    );
    let extent_count = r.read_len_u32(MAX_INLINE_WORM_EXTENTS, "worm extents", Endian::Little)?;
    let mut extents = Vec::with_capacity(extent_count);
    for _ in 0..extent_count {
        let ptr_len = usize::from(r.read_u16_le()?);
        let ptr = ExtentPtr::decode(r.read_slice(ptr_len)?)?;
        ptr.validate()?;
        extents.push(ptr);
    }
    r.finish()?;
    if extents_via_receipt && (receipt.is_none() || !extents.is_empty()) {
        return Err(Error::Corruption(
            "invalid WORM object entry receipt-backed extent flags".into(),
        ));
    }
    Ok(WormObjectEntry {
        dataset_id,
        key,
        generation,
        total_bytes,
        content_blake3,
        receipt,
        application_metadata,
        extents_via_receipt,
        extents,
    })
}

pub(in crate::backup::worm) fn resolve_entry_extents(
    snap: &Snapshot,
    entry: &WormObjectEntry,
) -> Result<Vec<ExtentPtr>> {
    if !entry.extents_via_receipt {
        let sum: u64 = entry
            .extents
            .iter()
            .try_fold(0u64, |acc, p| acc.checked_add(u64::from(p.raw_len)))
            .ok_or_else(|| Error::Corruption("WORM extent byte total overflow".into()))?;
        if sum != entry.total_bytes {
            return Err(Error::Corruption(
                format!("WORM object '{}' extent byte total mismatch", entry.key).into(),
            ));
        }
        return Ok(entry.extents.clone());
    }
    let Some(rcpt) = &entry.receipt else {
        return Err(Error::Corruption(
            "WORM receipt-backed object missing receipt".into(),
        ));
    };
    let stage_bytes = snap
        .get(&blob_keys::stage(rcpt.dataset_id, rcpt.operation_id))?
        .ok_or_else(|| Error::Corruption("WORM pinned receipt missing native blob stage".into()))?;
    let stage = blob_format::Stage::decode(&stage_bytes)?;
    let body = stage.manifest_id(rcpt.operation_id);
    let prefix = blob_keys::manifest_prefix(rcpt.dataset_id, body);
    let mut rows = snap.try_clone()?.export(Some(&prefix))?;
    let mut ptrs = Vec::new();
    let mut expected_offset = 0u64;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        if blob_keys::offset(row.key(), &prefix)? != expected_offset {
            return Err(Error::Corruption(
                "WORM manifest continuity mismatch".into(),
            ));
        }
        let block = blob_format::Block::decode(row.value())?;
        for ptr in block.ptrs {
            ptr.validate()?;
            expected_offset = expected_offset
                .checked_add(u64::from(ptr.raw_len))
                .ok_or_else(|| Error::Corruption("WORM manifest offset overflow".into()))?;
            ptrs.push(ptr);
        }
    }
    if expected_offset != entry.total_bytes || ptrs.len() as u64 != stage.chunks {
        return Err(Error::Corruption(
            format!("WORM object '{}' manifest length mismatch", entry.key).into(),
        ));
    }
    Ok(ptrs)
}

pub(in crate::backup::worm) fn assemble_and_verify_payload(
    slab: &dyn SlabPort,
    entry: &WormObjectEntry,
    extents: &[ExtentPtr],
) -> Result<Vec<u8>> {
    if entry.total_bytes == 0 {
        if !ct_eq(blake3::hash(b"").as_bytes(), &entry.content_blake3) {
            return Err(Error::Corruption(
                format!(
                    "WORM restored object '{}' content BLAKE3 mismatch",
                    entry.key
                )
                .into(),
            ));
        }
        return Ok(Vec::new());
    }
    let total_bytes = usize::try_from(entry.total_bytes)
        .map_err(|_| Error::InvalidArgument("WORM object size exceeds address space".into()))?;
    let mut buf = Vec::with_capacity(total_bytes);
    for chunk in extents.chunks(16) {
        let fetched = slab.get_batch(chunk)?;
        for (ptr, bytes) in chunk.iter().zip(fetched) {
            if bytes.len() != ptr.raw_len as usize {
                return Err(Error::Corruption(
                    format!("WORM slab extent length mismatch for '{}'", entry.key).into(),
                ));
            }
            if !ct_eq(blake3::hash(&bytes).as_bytes(), &ptr.content_id.0) {
                return Err(Error::Corruption(
                    format!("WORM slab extent BLAKE3 mismatch for '{}'", entry.key).into(),
                ));
            }
            buf.extend_from_slice(&bytes);
        }
    }
    if buf.len() as u64 != entry.total_bytes {
        return Err(Error::Corruption(
            format!("WORM restored object '{}' byte length mismatch", entry.key).into(),
        ));
    }
    if !ct_eq(blake3::hash(&buf).as_bytes(), &entry.content_blake3) {
        return Err(Error::Corruption(
            format!(
                "WORM restored object '{}' content BLAKE3 mismatch",
                entry.key
            )
            .into(),
        ));
    }
    Ok(buf)
}
