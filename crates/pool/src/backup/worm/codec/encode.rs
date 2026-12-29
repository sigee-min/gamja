#![forbid(unsafe_code)]
//! Binary encoding, lock-record validation, and snapshot write assembly for WORM backups.

use super::{
    MAX_INLINE_WORM_EXTENTS, MAX_WORM_LOCK_BYTES, MAX_WORM_OBJ_ENTRY_BYTES,
    MAX_WORM_SNAP_HEADER_BYTES, WORM_LOCK_MAGIC, WORM_LOCK_VERSION, WORM_LOCK_WIRE, WORM_OBJ_MAGIC,
    WORM_OBJ_VERSION, WORM_OBJ_WIRE, WORM_SNAP_MAGIC, WORM_SNAP_VERSION, WORM_SNAP_WIRE,
    WormObjectEntry, WormSnapshotHeader,
};
use crate::{
    backup::{
        validate_snapshot_id,
        worm::{
            SealWormSnapshotReq, WormObjectInput,
            roots::{encode_receipt, worm_lock_key, worm_obj_key, worm_pin_key, worm_snap_key},
        },
    },
    blob::{format as blob_format, keys as blob_keys},
};
use contracts::{
    binary_serde::{RawBytesRef, encode_into, encode_sealed},
    security_shield::{MAX_SHIELD_ID_BYTES, WormLockRecord},
    slab::{ExtentPtr, SlabPort},
};
use model::{
    Error, PreparedReceipt, Result,
    binary::{Endian, checked_u16_len, seal_versioned_frame},
    cdc::{FastCdcParams, Sketch, slice_with_super_features},
    validate_meta,
};
use volume::Snapshot;

pub(in crate::backup::worm) fn encode_worm_lock(record: &WormLockRecord) -> Result<Vec<u8>> {
    record.validate()?;
    let t = &record.target;
    let hint = 64
        + record.lock_id.len()
        + t.scope.len()
        + t.snapshot_id.len()
        + t.branch_id.as_ref().map_or(0, String::len)
        + t.reason.len()
        + t.principal_id.len()
        + record.sealed_by.len();
    let frame = encode_sealed(
        WORM_LOCK_MAGIC,
        WORM_LOCK_VERSION,
        hint,
        &(
            &record.lock_id,
            &t.scope,
            &t.snapshot_id,
            &t.branch_id,
            t.base_generation,
            record.retain_until_ms,
            record.sealed_at_ms,
            &t.reason,
            &t.principal_id,
            &record.sealed_by,
        ),
        WORM_LOCK_WIRE,
    )?;
    if frame.len() > MAX_WORM_LOCK_BYTES {
        return Err(Error::InvalidArgument(
            "serialized WORM lock record exceeds 16 KiB bound".into(),
        ));
    }
    Ok(frame)
}

pub(in crate::backup::worm) fn encode_worm_snapshot_header(
    header: &WormSnapshotHeader,
) -> Result<Vec<u8>> {
    if header.lock_id.len() > MAX_SHIELD_ID_BYTES || header.snapshot_id.len() > MAX_SHIELD_ID_BYTES
    {
        return Err(Error::InvalidArgument(
            "worm snapshot header id exceeds bound".into(),
        ));
    }
    let frame = encode_sealed(
        WORM_SNAP_MAGIC,
        WORM_SNAP_VERSION,
        52 + header.lock_id.len() + header.snapshot_id.len(),
        header,
        WORM_SNAP_WIRE,
    )?;
    if frame.len() > MAX_WORM_SNAP_HEADER_BYTES {
        return Err(Error::InvalidArgument(
            "serialized WORM snapshot header exceeds 4 KiB bound".into(),
        ));
    }
    Ok(frame)
}

pub(in crate::backup::worm) fn encode_worm_object_entry(
    entry: &WormObjectEntry,
) -> Result<Vec<u8>> {
    validate_meta(&entry.application_metadata)?;
    let hint = 160
        + entry.key.len()
        + entry.application_metadata.len()
        + entry.extents.len().saturating_mul(66);
    let frame = seal_versioned_frame(
        WORM_OBJ_MAGIC,
        WORM_OBJ_VERSION,
        Endian::Little,
        hint,
        |w| {
            let receipt_pair = entry.receipt.as_ref().map(|rcpt| {
                let raw = encode_receipt(rcpt);
                let (a, b) = raw.split_at(32);
                (
                    <[u8; 32]>::try_from(a).unwrap_or([0; 32]),
                    <[u8; 32]>::try_from(b).unwrap_or([0; 32]),
                )
            });
            encode_into(
                w.as_mut_vec(),
                &(
                    entry.dataset_id,
                    &entry.key,
                    entry.generation,
                    entry.total_bytes,
                    entry.content_blake3,
                    receipt_pair,
                    RawBytesRef(&entry.application_metadata),
                    entry.extents_via_receipt,
                ),
                WORM_OBJ_WIRE,
            )?;
            w.write_len_u32(
                entry.extents.len(),
                MAX_INLINE_WORM_EXTENTS,
                "worm extents",
                Endian::Little,
            )?;
            for ptr in &entry.extents {
                w.write_u16_le(checked_u16_len(ptr.encoded_len(), "worm extent_ptr")?);
                ptr.encode_into(w.as_mut_vec())?;
            }
            Ok(())
        },
    )?;
    if frame.len() > MAX_WORM_OBJ_ENTRY_BYTES {
        return Err(Error::InvalidArgument(
            "serialized WORM object entry exceeds 4 MiB bound".into(),
        ));
    }
    Ok(frame)
}

pub(in crate::backup::worm) fn build_and_validate_lock_record(
    req: &SealWormSnapshotReq,
) -> Result<WormLockRecord> {
    if req.retain_secs == 0 {
        return Err(Error::InvalidArgument(
            "worm retain_secs must be >= 1".into(),
        ));
    }
    validate_snapshot_id(&req.target.snapshot_id)?;
    let retain_until_ms = req
        .sealed_at_ms
        .checked_add(req.retain_secs.saturating_mul(1000))
        .ok_or(Error::InvalidArgument(
            "worm retain_until_ms overflow".into(),
        ))?;
    let record = WormLockRecord {
        lock_id: req.lock_id.clone(),
        target: req.target.clone(),
        retain_until_ms,
        sealed_at_ms: req.sealed_at_ms,
        sealed_by: req.sealed_by.clone(),
    };
    record.validate()?;
    Ok(record)
}

/// Resolve a WORM seal retry targeting an already-persisted `lock_id`.
///
/// - Exact effective deadline match (`existing.retain_until_ms == candidate.retain_until_ms`)
///   returns `Ok(None)` so the caller returns `existing` without mutating storage.
/// - Delayed same-duration retry with a strictly later `retain_until_ms` returns
///   `Ok(Some((updated, [lock_entry, pin_entry])))` so the caller monotonically extends and
///   persists both `worm_lock/` and `worm_pin/` to match the retry's later deadline.
/// - Any shorter deadline (`candidate.retain_until_ms < existing.retain_until_ms`), differing
///   retention duration, or differing target/actor fails closed with [`Error::Conflict`].
pub(in crate::backup::worm) type WormLockExtension = (WormLockRecord, [(Vec<u8>, Vec<u8>); 2]);

pub(in crate::backup::worm) fn resolve_worm_lock_replay(
    existing: &WormLockRecord,
    candidate: &WormLockRecord,
) -> Result<Option<WormLockExtension>> {
    let conflict = || {
        Error::Conflict(
            format!(
                "WORM lock '{}' already exists and is immutable",
                candidate.lock_id
            )
            .into(),
        )
    };
    if existing.lock_id != candidate.lock_id
        || existing.target != candidate.target
        || existing.sealed_by != candidate.sealed_by
    {
        return Err(conflict());
    }
    if existing.retain_until_ms == candidate.retain_until_ms {
        return Ok(None);
    }
    if candidate.retain_until_ms < existing.retain_until_ms {
        return Err(conflict());
    }
    let existing_duration = existing
        .retain_until_ms
        .saturating_sub(existing.sealed_at_ms);
    let candidate_duration = candidate
        .retain_until_ms
        .saturating_sub(candidate.sealed_at_ms);
    if existing_duration != candidate_duration {
        return Err(conflict());
    }
    let mut updated = existing.clone();
    updated.sealed_at_ms = candidate.sealed_at_ms;
    updated.retain_until_ms = candidate.retain_until_ms;
    let entries = [
        (worm_lock_key(&updated.lock_id), encode_worm_lock(&updated)?),
        (
            worm_pin_key(updated.target.base_generation, &updated.lock_id),
            encode_worm_pin_payload(&updated).to_vec(),
        ),
    ];
    Ok(Some((updated, entries)))
}

fn encode_worm_pin_payload(record: &WormLockRecord) -> [u8; 16] {
    let mut pin_payload = [0u8; 16];
    pin_payload[..8].copy_from_slice(&record.sealed_at_ms.to_be_bytes());
    pin_payload[8..].copy_from_slice(&record.retain_until_ms.to_be_bytes());
    pin_payload
}

pub(in crate::backup::worm) fn sort_and_validate_objects(
    objects: &[WormObjectInput],
) -> Result<Vec<&WormObjectInput>> {
    let mut sorted: Vec<&WormObjectInput> = objects.iter().collect();
    sorted.sort_by(|a, b| {
        a.dataset_id
            .cmp(&b.dataset_id)
            .then_with(|| a.key.cmp(&b.key))
    });
    for pair in sorted.windows(2) {
        if pair[0].dataset_id == pair[1].dataset_id && pair[0].key == pair[1].key {
            return Err(Error::InvalidArgument(
                "duplicate (dataset_id, key) in WORM snapshot input".into(),
            ));
        }
    }
    Ok(sorted)
}

pub(in crate::backup::worm) fn encode_worm_objects(
    snap: &Snapshot,
    lock_id: &str,
    slab: &dyn SlabPort,
    sorted_objects: &[&WormObjectInput],
    kv_writes: &mut Vec<(Vec<u8>, Vec<u8>)>,
    pinned_receipts: &mut Vec<PreparedReceipt>,
    staged_extents: &mut Vec<ExtentPtr>,
) -> Result<(u64, u64, [u8; 32])> {
    let mut total_bytes = 0u64;
    let mut manifest_hasher = blake3::Hasher::new();

    for (idx, obj) in sorted_objects.iter().enumerate() {
        validate_meta(&obj.application_metadata)?;
        let (content_blake3, receipt, extents_via_receipt, extents) =
            if let Some(rcpt) = &obj.receipt {
                if rcpt.dataset_id.0 != obj.dataset_id || rcpt.logical_bytes != obj.size {
                    return Err(Error::InvalidArgument(
                        "WORM object receipt dimensions mismatch".into(),
                    ));
                }
                pinned_receipts.push(rcpt.clone());
                let (via_receipt, extents) = collect_receipt_extents(snap, rcpt)?;
                let digest = obj.content_hash.map_or(rcpt.content_hash.0, |c| c.0);
                (digest, Some(rcpt.clone()), via_receipt, extents)
            } else if let Some(payload) = &obj.inline_payload {
                if payload.len() as u64 != obj.size {
                    return Err(Error::InvalidArgument(
                        "WORM inline payload length mismatch".into(),
                    ));
                }
                let digest = obj
                    .content_hash
                    .map_or_else(|| *blake3::hash(payload).as_bytes(), |c| c.0);
                if payload.is_empty() {
                    (digest, None, false, Vec::new())
                } else {
                    let mut slices: Vec<(&[u8], Sketch)> = Vec::new();
                    slice_with_super_features(payload, FastCdcParams::DEFAULT, |chunk, sketch| {
                        slices.push((chunk, sketch));
                        Ok(())
                    })?;
                    let ptrs = slab.put_batch(&slices)?;
                    staged_extents.extend_from_slice(&ptrs);
                    (digest, None, false, ptrs)
                }
            } else {
                if obj.size != 0 {
                    return Err(Error::InvalidArgument(
                        "non-empty WORM object requires PreparedReceipt or inline payload".into(),
                    ));
                }
                let digest = obj
                    .content_hash
                    .map_or_else(|| *blake3::hash(b"").as_bytes(), |c| c.0);
                (digest, None, false, Vec::new())
            };

        let entry = WormObjectEntry {
            dataset_id: obj.dataset_id,
            key: obj.key.clone(),
            generation: obj.generation,
            total_bytes: obj.size,
            content_blake3,
            receipt,
            application_metadata: obj.application_metadata.clone(),
            extents_via_receipt,
            extents,
        };
        let encoded_entry = encode_worm_object_entry(&entry)?;
        manifest_hasher.update(&(idx as u64).to_be_bytes());
        manifest_hasher.update(&encoded_entry);
        kv_writes.push((worm_obj_key(lock_id, idx as u64), encoded_entry));
        total_bytes = total_bytes.saturating_add(entry.total_bytes);
    }

    Ok((
        sorted_objects.len() as u64,
        total_bytes,
        *manifest_hasher.finalize().as_bytes(),
    ))
}

fn collect_receipt_extents(
    snap: &Snapshot,
    rcpt: &PreparedReceipt,
) -> Result<(bool, Vec<ExtentPtr>)> {
    if rcpt.logical_bytes == 0 {
        return Ok((false, Vec::new()));
    }
    let stage_bytes = snap
        .get(&blob_keys::stage(rcpt.dataset_id, rcpt.operation_id))?
        .ok_or_else(|| Error::Corruption("WORM pinned receipt missing native blob stage".into()))?;
    let stage = blob_format::Stage::decode(&stage_bytes)?;
    let body = stage.manifest_id(rcpt.operation_id);
    if stage.chunks as usize > MAX_INLINE_WORM_EXTENTS {
        return Ok((true, Vec::new()));
    }
    let prefix = blob_keys::manifest_prefix(rcpt.dataset_id, body);
    let mut rows = snap.try_clone()?.export(Some(&prefix))?;
    let mut ptrs = Vec::with_capacity(stage.chunks as usize);
    let mut expected_offset = 0u64;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        if blob_keys::offset(row.key(), &prefix)? != expected_offset {
            return Err(Error::Corruption(
                "WORM manifest block continuity mismatch".into(),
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
    if expected_offset != rcpt.logical_bytes || ptrs.len() as u64 != stage.chunks {
        return Err(Error::Corruption(
            "WORM manifest bytes differ from pinned receipt".into(),
        ));
    }
    Ok((false, ptrs))
}

pub(in crate::backup::worm) fn append_manifest_and_pin_writes(
    record: &WormLockRecord,
    object_count: u64,
    total_bytes: u64,
    manifest_blake3: [u8; 32],
    kv_writes: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<()> {
    let header = WormSnapshotHeader {
        lock_id: record.lock_id.clone(),
        snapshot_id: record.target.snapshot_id.clone(),
        object_count,
        total_bytes,
        manifest_blake3,
    };
    let encoded_header = encode_worm_snapshot_header(&header)?;
    kv_writes.push((worm_snap_key(&record.lock_id), encoded_header));

    kv_writes.push((
        worm_pin_key(record.target.base_generation, &record.lock_id),
        encode_worm_pin_payload(record).to_vec(),
    ));
    kv_writes.push((
        contracts::branch_cow::pins::LAST_MADE.to_vec(),
        crate::blob::mint()?.0.to_be_bytes().to_vec(),
    ));
    Ok(())
}
