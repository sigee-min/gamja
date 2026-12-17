//! Bounded 32 MiB circular telemetry ring buffer (`telemetry.ring`) and `P2` 60-second
//! `_gamja_ops` rollup aggregator/downsampler (`b"\x82ops/{1m,5m,1h}/..."`).
#![forbid(unsafe_code)]

mod codec;
mod scan;

use codec::{
    RING_HEADER_BYTES, RingHeader, append_locked, read_ring_header, validate_ring_payload,
    write_ring_header,
};
use model::{Error, Result};
use parking_lot::Mutex;
use scan::{scan_ring_metadata, scan_ring_records};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

pub use crate::telemetry_rollup::{
    DownsampleReport, FlushReport, OPS_KEY_PREFIX, ROLLUP_1H_BUCKET_MS, ROLLUP_1H_PREFIX,
    ROLLUP_1H_TTL_SECS, ROLLUP_1M_BUCKET_MS, ROLLUP_1M_PREFIX, ROLLUP_1M_TTL_SECS,
    ROLLUP_5M_BUCKET_MS, ROLLUP_5M_PREFIX, ROLLUP_5M_TTL_SECS, RollupBucket, RollupResolution,
    TelemetryRollupStore, TelemetrySample, decode_rollup_key, encode_rollup_key,
};

/// Fixed maximum size ceiling for `telemetry.ring` (32 MiB).
pub const TELEMETRY_RING_CAPACITY_BYTES: usize = 32 * 1024 * 1024;
/// Minimum valid circular ring buffer capacity (4 KiB).
pub const MIN_TELEMETRY_RING_CAPACITY_BYTES: usize = 4096;
/// Maximum payload bytes for a single ring record (64 KiB) to bound memory usage.
pub const MAX_RING_RECORD_BYTES: usize = 64 * 1024;

const RING_FILE_NAME: &str = "telemetry.ring";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingRecoveryStats {
    pub recovered_records: usize,
    pub corrupted_tails_skipped: usize,
    pub truncated_bytes: u64,
}

/// Best-effort inspection of an existing ring, without write or recovery privileges.
#[derive(Debug)]
pub struct RingInspection {
    pub capacity_bytes: u64,
    pub next_seq: u64,
    pub recovery_stats: RingRecoveryStats,
    pub recent_records: Vec<RingRecord>,
}

pub(super) struct RingState {
    pub(super) file: File,
    header: RingHeader,
    pub(super) write_pos: u64,
    pub(super) file_len: u64,
}

/// File-backed (`<state_dir>/telemetry.ring`) bounded fixed-size circular ring buffer.
/// Enforces an exact capacity ceiling (<= 32 MiB), recovers cleanly from partial or
/// corrupted tails, allocates strictly bounded memory, and never blocks on Store/Raft I/O.
pub struct TelemetryRingBuffer {
    path: PathBuf,
    capacity_bytes: usize,
    data_capacity: u64,
    recovery_stats: RingRecoveryStats,
    state: Mutex<RingState>,
}

impl TelemetryRingBuffer {
    /// Open or create `<state_dir>/telemetry.ring` with the 32 MiB fixed ceiling.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_capacity(state_dir, TELEMETRY_RING_CAPACITY_BYTES)
    }

    /// Open or create `<state_dir>/telemetry.ring` with an explicit ceiling `<= 32 MiB`.
    pub fn open_with_capacity(state_dir: impl AsRef<Path>, capacity_bytes: usize) -> Result<Self> {
        if !(MIN_TELEMETRY_RING_CAPACITY_BYTES..=TELEMETRY_RING_CAPACITY_BYTES)
            .contains(&capacity_bytes)
        {
            return Err(Error::InvalidArgument(
                "telemetry.ring capacity must be between 4 KiB and 32 MiB".into(),
            ));
        }
        let dir = state_dir.as_ref();
        fs::create_dir_all(dir)?;
        let path = dir.join(RING_FILE_NAME);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        let data_capacity = (capacity_bytes - RING_HEADER_BYTES) as u64;
        let mut file_len = file.metadata()?.len();
        let mut recovery_stats = RingRecoveryStats::default();

        if file_len > capacity_bytes as u64 {
            recovery_stats.truncated_bytes = file_len - capacity_bytes as u64;
            file.set_len(capacity_bytes as u64)?;
            file_len = capacity_bytes as u64;
        }

        let (header, write_pos) = if file_len < RING_HEADER_BYTES as u64 {
            // No record area remains, and a truncation into the header could
            // have removed the newest reservation. Start a new incarnation.
            let mut identity = [0u8; 16];
            getrandom::fill(&mut identity).map_err(Error::backend)?;
            let header = RingHeader {
                identity,
                capacity_bytes: capacity_bytes as u64,
                next_seq: 1,
                generation: 0,
            };
            file.set_len(0)?;
            write_ring_header(&mut file, &header)?;
            file.set_len(RING_HEADER_BYTES as u64)?;
            file_len = RING_HEADER_BYTES as u64;
            (header, 0)
        } else {
            // With neither slot valid, retained records cannot be attributed
            // to an incarnation. Never give those records a new identity.
            let mut header = read_ring_header(&mut file)?;
            let (scan_stats, max_seq, max_end_abs) =
                scan_ring_metadata(&mut file, file_len, capacity_bytes as u64)?;
            recovery_stats.recovered_records = scan_stats.recovered_records;
            recovery_stats.corrupted_tails_skipped = scan_stats.corrupted_tails_skipped;

            let write_pos = max_end_abs.map_or(0, |end| end - RING_HEADER_BYTES as u64);
            header.recover(&mut file, capacity_bytes as u64, max_seq)?;
            (header, write_pos)
        };
        file.sync_all()?;
        model::fs::sync_dir(dir)?;

        Ok(Self {
            path,
            capacity_bytes,
            data_capacity,
            recovery_stats,
            state: Mutex::new(RingState {
                file,
                header,
                write_pos,
                file_len,
            }),
        })
    }

    /// Inspect an existing ring using only a read-only file descriptor and its
    /// recorded capacity. No creation, truncation, or recovery writes occur.
    ///
    /// A live writer is not locked: this is a best-effort, checksum-validated
    /// view, not an atomic snapshot. Report invalid metadata, invalid lengths,
    /// I/O failures and observable concurrent appends instead of repairing the
    /// file. A partially overwritten record may be skipped after the writer
    /// reserves its sequence; corruption counts describe the observed scan.
    pub fn inspect(path: impl AsRef<Path>, max_records: usize) -> Result<RingInspection> {
        let path = path.as_ref();
        // Reject non-regular paths before opening (e.g. a FIFO could block).
        if !fs::metadata(path)?.is_file() {
            return Err(Error::InvalidArgument(
                "telemetry.ring is not a regular file".into(),
            ));
        }
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let header = read_ring_header(&mut file)
            .map_err(|_| Error::corruption("invalid or unreadable telemetry.ring header"))?;
        if !(MIN_TELEMETRY_RING_CAPACITY_BYTES as u64..=TELEMETRY_RING_CAPACITY_BYTES as u64)
            .contains(&header.capacity_bytes)
            || file_len < RING_HEADER_BYTES as u64
            || file_len > header.capacity_bytes
            || header.next_seq == 0
        {
            return Err(Error::corruption(
                "invalid telemetry.ring capacity, length or sequence",
            ));
        }

        let (recovery_stats, max_seq, _) =
            scan_ring_metadata(&mut file, file_len, header.capacity_bytes)?;
        let recent_records = read_filtered(&mut file, file_len, None, max_records)?;
        let after = read_ring_header(&mut file).map_err(|_| {
            Error::corruption("invalid or unreadable telemetry.ring header after scan")
        })?;
        let latest_seq = recent_records
            .last()
            .map_or(max_seq, |r| max_seq.max(r.seq));
        if header != after
            || file.metadata()?.len() != file_len
            || (header.next_seq != u64::MAX && latest_seq >= header.next_seq)
        {
            return Err(Error::conflict("telemetry.ring changed during inspection"));
        }

        Ok(RingInspection {
            capacity_bytes: header.capacity_bytes,
            next_seq: header.next_seq,
            recovery_stats,
            recent_records,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }
    pub fn recovery_stats(&self) -> RingRecoveryStats {
        self.recovery_stats
    }

    pub fn file_len(&self) -> Result<u64> {
        Ok(self.state.lock().file_len)
    }

    /// Durable next-sequence watermark, or `u64::MAX` when exhausted.
    pub fn next_seq(&self) -> Result<u64> {
        Ok(self.state.lock().header.next_seq)
    }

    /// Persisted identity of this ring incarnation, unchanged by tail recovery.
    pub(crate) fn identity(&self) -> [u8; 16] {
        self.state.lock().header.identity
    }

    /// Append a bounded record, wrapping cleanly over oldest records when reaching the ceiling.
    /// Returns `ResourceExhausted` rather than reusing a sequence when the watermark is exhausted.
    pub fn append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<u64> {
        validate_ring_payload(payload, self.data_capacity)?;
        let mut state = self.state.lock();
        append_locked(&mut state, self.data_capacity, timestamp_ms, payload)
    }

    /// Non-blocking append that uses `try_lock` and returns `Ok(None)` if contended.
    /// Has the same sequence exhaustion behavior as [`Self::append`].
    pub fn try_append(&self, timestamp_ms: u64, payload: &[u8]) -> Result<Option<u64>> {
        validate_ring_payload(payload, self.data_capacity)?;
        let Some(mut state) = self.state.try_lock() else {
            return Ok(None);
        };
        append_locked(&mut state, self.data_capacity, timestamp_ms, payload).map(Some)
    }

    /// Read up to `max_records` newest valid records in chronological `seq` order.
    pub fn read_recent(&self, max_records: usize) -> Result<Vec<RingRecord>> {
        self.read_filtered(None, max_records)
    }

    /// Read up to `max_records` valid records with `seq > after_seq` in `seq` order.
    pub fn read_since(&self, after_seq: u64, max_records: usize) -> Result<Vec<RingRecord>> {
        self.read_filtered(Some(after_seq), max_records)
    }

    fn read_filtered(&self, after_seq: Option<u64>, max_records: usize) -> Result<Vec<RingRecord>> {
        if max_records == 0 {
            return Ok(Vec::new());
        }
        let mut state = self.state.lock();
        // The watermark normally bounds all valid sequences exclusively. At
        // saturation it also admits a recovered record at u64::MAX, although
        // the writer cannot reserve that sequence.
        let max_possible_seq = if state.header.next_seq == u64::MAX {
            u64::MAX
        } else {
            state.header.next_seq - 1
        };
        if after_seq.is_some_and(|after| after >= max_possible_seq) {
            return Ok(Vec::new());
        }
        let file_len = state.file_len.min(self.capacity_bytes as u64);
        read_filtered(&mut state.file, file_len, after_seq, max_records)
    }

    pub fn flush(&self) -> Result<()> {
        let state = self.state.lock();
        state.file.sync_data()?;
        Ok(())
    }
}

fn read_filtered(
    file: &mut File,
    file_len: u64,
    after_seq: Option<u64>,
    max_records: usize,
) -> Result<Vec<RingRecord>> {
    if max_records == 0 {
        return Ok(Vec::new());
    }
    let mut kept: BTreeMap<u64, RingRecord> = BTreeMap::new();
    scan_ring_records(
        file,
        file_len,
        || {},
        |_, rec_hdr, payload| {
            if let Some(after) = after_seq
                && rec_hdr.seq <= after
            {
                return Ok(());
            }
            if kept.len() == max_records {
                let outside_limit = if after_seq.is_some() {
                    kept.last_key_value()
                        .is_some_and(|(&last, _)| rec_hdr.seq > last)
                } else {
                    kept.first_key_value()
                        .is_some_and(|(&first, _)| rec_hdr.seq < first)
                };
                if outside_limit {
                    return Ok(());
                }
            }
            // Materialize only candidates that can enter the retained set.
            // Equal keys still replace the preceding physical record.
            kept.insert(
                rec_hdr.seq,
                RingRecord {
                    seq: rec_hdr.seq,
                    timestamp_ms: rec_hdr.timestamp_ms,
                    payload: payload.to_vec(),
                },
            );
            if kept.len() > max_records {
                if after_seq.is_some() {
                    let _ = kept.pop_last();
                } else {
                    let _ = kept.pop_first();
                }
            }
            Ok(())
        },
    )?;
    Ok(kept.into_values().collect())
}

