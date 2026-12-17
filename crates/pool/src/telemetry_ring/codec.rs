//! On-disk header/record framing, BLAKE3 verification, and append writes for `telemetry.ring`.

use super::{
    MAX_RING_RECORD_BYTES, MIN_TELEMETRY_RING_CAPACITY_BYTES, RingState,
    TELEMETRY_RING_CAPACITY_BYTES,
};
use model::{
    Error, Result,
    binary::{read_bytes, read_u64_le, seal_blake3_frame, verify_blake3_frame},
};
use std::{
    fs::File,
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
};

const RING_HEADER_MAGIC: &[u8; 8] = &model::binary::Magic::PoolTelemetryRingHeader.as_8();
const RING_HEADER_SLOT_BYTES: usize = 80;
pub(super) const RING_HEADER_BYTES: usize = 2 * RING_HEADER_SLOT_BYTES;
pub(super) const RECORD_MAGIC: &[u8; 4] = &model::binary::Magic::PoolTelemetryRecord.as_4();
pub(super) const RECORD_HEADER_BYTES: usize = 56;
/// Bytes retained between scan chunks so split magic values are not missed.
pub(super) const RECORD_SCAN_OVERLAP_BYTES: usize = RECORD_MAGIC.len() - 1;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RingHeader {
    pub(super) identity: [u8; 16],
    pub(super) capacity_bytes: u64,
    /// Durable reservation watermark. `u64::MAX` is the terminal exhausted
    /// state; the last sequence that can be reserved is `u64::MAX - 1`.
    pub(super) next_seq: u64,
    pub(super) generation: u64,
}

impl RingHeader {
    fn slot_offset(&self) -> u64 {
        (self.generation % 2) * RING_HEADER_SLOT_BYTES as u64
    }

    fn advanced(&self, capacity_bytes: u64, next_seq: u64) -> Result<Self> {
        Ok(Self {
            identity: self.identity,
            capacity_bytes,
            next_seq,
            generation: self.generation.checked_add(1).ok_or_else(|| {
                Error::ResourceExhausted("telemetry.ring header generation exhausted".into())
            })?,
        })
    }

    fn reservation(&self) -> Result<Self> {
        let next_seq = self.next_seq.checked_add(1).ok_or_else(|| {
            Error::ResourceExhausted("telemetry.ring sequence space exhausted".into())
        })?;
        self.advanced(self.capacity_bytes, next_seq)
    }

    /// Publish to the inactive slot. A failed write or sync leaves the previous
    /// slot authoritative in memory, so retries cannot overwrite that slot.
    fn publish(&mut self, file: &mut File, next: Self) -> Result<()> {
        write_ring_header(file, &next)?;
        *self = next;
        Ok(())
    }

    pub(super) fn recover(
        &mut self,
        file: &mut File,
        capacity_bytes: u64,
        max_seq: u64,
    ) -> Result<()> {
        // Neither the validated header nor the newest valid record may lower
        // the other's watermark. The scan determines write position, not
        // permission to reuse a reservation. Saturation preserves exhaustion
        // when the scan reaches the sequence-space boundary.
        let next = self.advanced(capacity_bytes, self.next_seq.max(max_seq.saturating_add(1)))?;
        self.publish(file, next)
    }
}

#[derive(Clone, Copy)]
pub(super) struct ParsedRecordHeader {
    pub(super) seq: u64,
    pub(super) timestamp_ms: u64,
}

pub(super) fn validate_ring_payload(payload: &[u8], data_capacity: u64) -> Result<()> {
    if payload.len() > MAX_RING_RECORD_BYTES {
        return Err(Error::InvalidArgument(
            "telemetry.ring record exceeds 64 KiB cap".into(),
        ));
    }
    let rec_len = RECORD_HEADER_BYTES + payload.len();
    if rec_len as u64 > data_capacity {
        return Err(Error::InvalidArgument(
            "telemetry.ring record exceeds ring data capacity".into(),
        ));
    }
    Ok(())
}

pub(super) fn append_locked(
    state: &mut RingState,
    data_capacity: u64,
    timestamp_ms: u64,
    payload: &[u8],
) -> Result<u64> {
    let rec_len = (RECORD_HEADER_BYTES + payload.len()) as u64;
    let seq = state.header.next_seq;
    // Reserve the sequence durably before any record bytes become visible.
    // Even a failed/partial append may leave a valid record for a later scan,
    // so its sequence must not be reused by a subsequent append.
    let reserved = state.header.reservation()?;
    let hdr = encode_record_header(seq, timestamp_ms, payload)?;
    state.header.publish(&mut state.file, reserved)?;

    if state.write_pos + rec_len > data_capacity {
        // Zero-fill trailing tail gap (<= 64 KiB) before wrapping to offset 0.
        let tail_gap = data_capacity.saturating_sub(state.write_pos) as usize;
        if tail_gap > 0 && RING_HEADER_BYTES as u64 + state.write_pos < state.file_len {
            let writable_gap = tail_gap.min(
                state
                    .file_len
                    .saturating_sub(RING_HEADER_BYTES as u64 + state.write_pos)
                    as usize,
            );
            if writable_gap > 0 {
                state
                    .file
                    .seek(SeekFrom::Start(RING_HEADER_BYTES as u64 + state.write_pos))?;
                let zeros = vec![0u8; writable_gap];
                state.file.write_all(&zeros)?;
            }
        }
        state.write_pos = 0;
    }

    let abs_pos = RING_HEADER_BYTES as u64 + state.write_pos;
    state.file.seek(SeekFrom::Start(abs_pos))?;
    state.file.write_all(&hdr)?;
    state.file.write_all(payload)?;

    state.write_pos += rec_len;
    let end_abs = RING_HEADER_BYTES as u64 + state.write_pos;
    if end_abs > state.file_len {
        state.file_len = end_abs.min(state.header.capacity_bytes);
    }

    state.file.sync_data()?;
    Ok(seq)
}

pub(super) fn write_ring_header(file: &mut File, header: &RingHeader) -> Result<()> {
    let buf = encode_ring_header(header);
    file.seek(SeekFrom::Start(header.slot_offset()))?;
    file.write_all(&buf)?;
    file.sync_data()?;
    Ok(())
}

pub(super) fn read_ring_header(file: &mut File) -> Result<RingHeader> {
    let first = read_header_slot(file, 0)?;
    let second = read_header_slot(file, RING_HEADER_SLOT_BYTES as u64)?;
    match (first, second) {
        (Some(a), Some(b)) => {
            let (older, newer) = if a.generation < b.generation {
                (a, b)
            } else {
                (b, a)
            };
            if older.identity != newer.identity || older.next_seq > newer.next_seq {
                return Err(Error::corruption(
                    "inconsistent telemetry.ring header slots",
                ));
            }
            Ok(newer)
        }
        (Some(header), None) | (None, Some(header)) => Ok(header),
        (None, None) => Err(Error::corruption("no valid telemetry.ring header slot")),
    }
}

fn read_header_slot(file: &mut File, offset: u64) -> Result<Option<RingHeader>> {
    let mut buf = [0u8; RING_HEADER_SLOT_BYTES];
    file.seek(SeekFrom::Start(offset))?;
    match file.read_exact(&mut buf) {
        Ok(()) => Ok(decode_ring_header(&buf)
            .ok()
            .filter(|header| header.slot_offset() == offset)),
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn encode_ring_header(header: &RingHeader) -> Vec<u8> {
    let mut body = [0u8; 40];
    body[..16].copy_from_slice(&header.identity);
    body[16..24].copy_from_slice(&header.capacity_bytes.to_le_bytes());
    body[24..32].copy_from_slice(&header.next_seq.to_le_bytes());
    body[32..].copy_from_slice(&header.generation.to_le_bytes());
    seal_blake3_frame(RING_HEADER_MAGIC, &body)
}

fn decode_ring_header(bytes: &[u8]) -> Result<RingHeader> {
    let body = verify_blake3_frame(bytes, RING_HEADER_MAGIC, 40)?;
    if body.len() != 40 {
        return Err(Error::corruption("invalid telemetry.ring header length"));
    }
    let header = RingHeader {
        identity: read_bytes(&body[..16])?,
        capacity_bytes: read_u64_le(&body[16..24])?,
        next_seq: read_u64_le(&body[24..32])?,
        generation: read_u64_le(&body[32..])?,
    };
    if header.next_seq == 0
        || !(MIN_TELEMETRY_RING_CAPACITY_BYTES as u64..=TELEMETRY_RING_CAPACITY_BYTES as u64)
            .contains(&header.capacity_bytes)
    {
        return Err(Error::corruption("invalid telemetry.ring header metadata"));
    }
    Ok(header)
}

pub(super) fn encode_record_header(
    seq: u64,
    timestamp_ms: u64,
    payload: &[u8],
) -> Result<[u8; RECORD_HEADER_BYTES]> {
    let payload_len = model::binary::checked_u32_len(payload.len(), "telemetry_ring_payload")?;
    let mut hdr = [0u8; RECORD_HEADER_BYTES];
    hdr[0..4].copy_from_slice(RECORD_MAGIC);
    hdr[4..12].copy_from_slice(&seq.to_le_bytes());
    hdr[12..20].copy_from_slice(&timestamp_ms.to_le_bytes());
    hdr[20..24].copy_from_slice(&payload_len.to_le_bytes());
    let checksum = record_checksum(&hdr[..24], payload);
    hdr[24..56].copy_from_slice(checksum.as_bytes());
    Ok(hdr)
}

fn record_checksum(prefix: &[u8], payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prefix);
    hasher.update(payload);
    hasher.finalize()
}

pub(super) fn find_record_start(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(RECORD_MAGIC.len())
        .position(|window| window == RECORD_MAGIC)
}

pub(super) struct RecordFrame<'a> {
    pub(super) header: ParsedRecordHeader,
    pub(super) payload: &'a [u8],
    pub(super) end_abs: u64,
}

pub(super) enum RecordRead<'a> {
    Valid(RecordFrame<'a>),
    Corrupt,
    // No later candidate can fit a complete header within this extent.
    TruncatedHeader,
}

/// Reuses a single bounded payload buffer across candidate reads. A malformed
/// frame within the scan extent is recoverable; actual file I/O errors propagate.
pub(super) struct RecordReader {
    payload: Vec<u8>,
}

impl RecordReader {
    pub(super) fn new() -> Self {
        Self {
            payload: vec![0; MAX_RING_RECORD_BYTES],
        }
    }

    pub(super) fn read_at(
        &mut self,
        file: &mut File,
        start: u64,
        effective_len: u64,
    ) -> Result<RecordRead<'_>> {
        let remaining = effective_len.saturating_sub(start);
        if remaining < RECORD_HEADER_BYTES as u64 {
            return Ok(RecordRead::TruncatedHeader);
        }

        let mut hdr = [0u8; RECORD_HEADER_BYTES];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut hdr)?;
        if &hdr[..4] != RECORD_MAGIC {
            return Ok(RecordRead::Corrupt);
        }
        let seq = model::binary::read_u64_le(&hdr[4..12])?;
        let timestamp_ms = model::binary::read_u64_le(&hdr[12..20])?;
        let payload_len = model::binary::read_u32_le(&hdr[20..24])? as usize;
        let frame_len = RECORD_HEADER_BYTES as u64 + payload_len as u64;
        if seq == 0 || payload_len > MAX_RING_RECORD_BYTES || frame_len > remaining {
            return Ok(RecordRead::Corrupt);
        }

        let payload = &mut self.payload[..payload_len];
        file.read_exact(payload)?;
        if record_checksum(&hdr[..24], payload).as_bytes() != &hdr[24..56] {
            return Ok(RecordRead::Corrupt);
        }

        Ok(RecordRead::Valid(RecordFrame {
            header: ParsedRecordHeader { seq, timestamp_ms },
            payload,
            end_abs: start + frame_len,
        }))
    }
}

