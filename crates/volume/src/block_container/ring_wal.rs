//! Preallocated circular ring WAL (`RingWal`) for self-contained raw-block containers.
#![forbid(unsafe_code)]

use super::layout::RegionBounds;
use super::ring_wal_codec::{
    FRAME_HEADER_BYTES, FrameSpan, RING_DATA_OFFSET, RingState, WRAP_LEN_SENTINEL,
    encode_wrap_sentinel, frame_padded_len, max_frame_payload_len, validate_lane_bounds,
    verify_frame_digest,
};
pub use super::ring_wal_codec::{RingFrameBuf, RingWalHeader};
use crate::{Error, PAGE_BYTES, Result, device::IoFile};
use model::binary::{BLAKE3_TRAILER_LEN, Magic, read_u32_be, read_u64_be};
use parking_lot::Mutex;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
#[cfg(any(test, feature = "test-fast-sync"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{collections::VecDeque, sync::Arc};

/// Circular preallocated WAL lane inside Region 2 of a [`super::BlockContainer`].
pub struct RingWal {
    file: Arc<IoFile>,
    bounds: RegionBounds,
    data_len: u64,
    state: Mutex<RingState>,
    #[cfg(any(test, feature = "test-fast-sync"))]
    fail_next_sync_after_write: AtomicBool,
    #[cfg(test)]
    validated_frames: AtomicUsize,
    #[cfg(test)]
    scan_passes: AtomicUsize,
}

impl RingWal {
    /// Initialize a fresh ring WAL lane on disk (dual-slot header: active slot 0 + cleared slot 1).
    pub(crate) fn format_lane(file: Arc<IoFile>, bounds: RegionBounds) -> Result<Self> {
        let data_len = validate_lane_bounds(bounds)?;
        let header = RingWalHeader {
            generation: 1,
            epoch: 1,
            checkpoint_seq: 0,
            head_offset: 0,
            tail_offset: 0,
        };
        let encoded = header.encode()?;
        let zero = [0u8; PAGE_BYTES];
        file.write_all_at(&encoded, bounds.offset)?;
        file.write_all_at(&zero, bounds.offset + PAGE_BYTES as u64)?;
        file.write_all_at(&zero, bounds.offset + RING_DATA_OFFSET)?;
        file.sync_data()?;
        Ok(Self {
            file,
            bounds,
            data_len,
            state: Mutex::new(RingState::new_empty(header, false)),
            #[cfg(any(test, feature = "test-fast-sync"))]
            fail_next_sync_after_write: AtomicBool::new(false),
            #[cfg(test)]
            validated_frames: AtomicUsize::new(0),
            #[cfg(test)]
            scan_passes: AtomicUsize::new(0),
        })
    }

    /// Open an existing ring WAL lane; if `allow_journal_delegated` is true and page 0 carries
    /// `Magic::VolumeJournalLog`, returns a delegated handle owned by `journal::Shard`.
    pub(crate) fn open_lane(
        file: Arc<IoFile>,
        bounds: RegionBounds,
        allow_journal_delegated: bool,
    ) -> Result<Self> {
        let data_len = validate_lane_bounds(bounds)?;
        let mut slot0 = [0u8; PAGE_BYTES];
        let mut slot1 = [0u8; PAGE_BYTES];
        file.read_exact_at(&mut slot0, bounds.offset)?;
        if allow_journal_delegated && &slot0[..8] == Magic::VolumeJournalLog.as_bytes() {
            return Ok(Self {
                file,
                bounds,
                data_len,
                state: Mutex::new(RingState::new_empty(
                    RingWalHeader {
                        generation: 1,
                        epoch: 1,
                        checkpoint_seq: 0,
                        head_offset: 0,
                        tail_offset: 0,
                    },
                    true,
                )),
                #[cfg(any(test, feature = "test-fast-sync"))]
                fail_next_sync_after_write: AtomicBool::new(false),
                #[cfg(test)]
                validated_frames: AtomicUsize::new(0),
                #[cfg(test)]
                scan_passes: AtomicUsize::new(0),
            });
        }
        file.read_exact_at(&mut slot1, bounds.offset + PAGE_BYTES as u64)?;
        // The newest decodable slot is active regardless of generation parity: images
        // formatted with generation 1 in slot 0 and images rotated by any prior writer both
        // recover their real active slot, and the next rotation targets the other one.
        let (active_slot, best) = [RingWalHeader::decode(&slot0), RingWalHeader::decode(&slot1)]
            .into_iter()
            .zip(0u64..)
            .filter_map(|(header, slot)| header.ok().map(|h| (slot, h)))
            .filter(|(_, h)| h.head_offset < data_len && h.tail_offset <= data_len)
            .max_by_key(|(_, h)| h.generation)
            .ok_or_else(|| Error::Corruption("no valid ring WAL header slot found".into()))?;
        Ok(Self {
            file,
            bounds,
            data_len,
            state: Mutex::new(RingState::new_unrecovered(best, active_slot)),
            #[cfg(any(test, feature = "test-fast-sync"))]
            fail_next_sync_after_write: AtomicBool::new(false),
            #[cfg(test)]
            validated_frames: AtomicUsize::new(0),
            #[cfg(test)]
            scan_passes: AtomicUsize::new(0),
        })
    }

    pub fn bounds(&self) -> RegionBounds {
        self.bounds
    }

    pub fn data_capacity(&self) -> u64 {
        self.data_len
    }

    /// Largest payload a single frame may carry in this formatted lane (empty-ring admission).
    pub fn max_payload_len(&self) -> usize {
        max_frame_payload_len(self.data_len)
    }

    /// On-disk padded length of a frame carrying `payload_len` bytes.
    pub fn padded_frame_len(payload_len: usize) -> Result<u64> {
        Ok(frame_padded_len(payload_len)? as u64)
    }

    pub fn checkpoint_seq(&self) -> u64 {
        self.state.lock().header.checkpoint_seq
    }

    pub fn last_seq(&self) -> u64 {
        let mut st = self.state.lock();
        if !st.recovered && !st.delegated {
            let _ = self.scan_frames_locked(&mut st, |_, _| Ok(()));
        }
        st.last_seq
    }

    pub fn used_bytes(&self) -> u64 {
        let mut st = self.state.lock();
        if !st.recovered && !st.delegated {
            let _ = self.scan_frames_locked(&mut st, |_, _| Ok(()));
        }
        st.used_bytes
    }

    #[cfg(test)]
    pub(crate) fn validated_frames(&self) -> usize {
        self.validated_frames.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn scan_passes(&self) -> usize {
        self.scan_passes.load(Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(crate) fn inject_next_sync_failure_after_write(&self) {
        self.fail_next_sync_after_write
            .store(true, Ordering::Release);
    }

    /// Append one frame to the circular ring (`write_all_at` + `sync_data()`), returning its sequence.
    pub fn append_frame(&self, payload: &[u8]) -> Result<u64> {
        let mut frame = RingFrameBuf::default();
        frame.prepare(payload.len())?.copy_from_slice(payload);
        self.append_prepared(&mut frame)
    }

    /// Append a frame whose payload was encoded in place via [`RingFrameBuf::prepare`],
    /// stamping its header and trailer under the append lock and returning its sequence.
    pub fn append_prepared(&self, frame: &mut RingFrameBuf) -> Result<u64> {
        let mut st = self.state.lock();
        if st.delegated {
            return Err(Error::Conflict(
                "ring lane is delegated to journal::Shard".into(),
            ));
        }
        self.ensure_recovered_locked(&mut st)?;
        let padded = frame.padded_len() as u64;
        if padded == 0 || padded > Self::padded_frame_len(self.max_payload_len())? {
            return Err(Error::InvalidArgument(
                "ring WAL frame exceeds lane data capacity".into(),
            ));
        }
        let seq = st
            .last_seq
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("ring WAL sequence overflow".into()))?;
        let epoch = st.header.epoch;
        let head = st.header.head_offset;
        let write_pos = st.write_pos;
        let has_live = !st.frames.is_empty();

        let (target_rel, wrapped) = if !has_live || write_pos > head {
            if padded <= self.data_len - write_pos {
                (write_pos, false)
            } else if has_live && head >= padded + PAGE_BYTES as u64 {
                (0, true)
            } else {
                return Err(Error::ResourceExhausted(
                    "ring WAL is full; checkpoint required".into(),
                ));
            }
        } else if padded + PAGE_BYTES as u64 <= head - write_pos {
            (write_pos, false)
        } else {
            return Err(Error::ResourceExhausted(
                "ring WAL is full; checkpoint required".into(),
            ));
        };

        let frame_bytes = frame.seal(epoch, seq)?;
        if wrapped && write_pos < self.data_len {
            let sentinel = encode_wrap_sentinel(epoch)?;
            self.file
                .write_all_at(&sentinel, self.phys_offset(write_pos))?;
        }
        // Recovery eligibility boundary: once frame bytes are submitted to the WAL file,
        // any write or sync_data I/O error may leave a complete, replayable frame on disk.
        self.file
            .write_all_at(frame_bytes, self.phys_offset(target_rel))
            .map_err(|error| {
                Error::OutcomeUnknown(
                    format!("ring WAL frame write failed; frame may be replayable: {error}").into(),
                )
            })?;
        #[cfg(any(test, feature = "test-fast-sync"))]
        let sync_res = if self
            .fail_next_sync_after_write
            .swap(false, Ordering::AcqRel)
        {
            Err(std::io::Error::other(
                "injected ring WAL sync_data failure after frame write",
            ))
        } else {
            self.file.sync_data()
        };
        #[cfg(not(any(test, feature = "test-fast-sync")))]
        let sync_res = self.file.sync_data();
        sync_res.map_err(|error| {
            Error::OutcomeUnknown(
                format!(
                    "ring WAL sync_data failed after frame write; frame may be replayable: {error}"
                )
                .into(),
            )
        })?;

        let end = target_rel + padded;
        let wrap_overhead = if wrapped {
            self.data_len - write_pos
        } else {
            0
        };
        st.used_bytes = st.used_bytes.saturating_add(padded + wrap_overhead);
        st.last_seq = seq;
        st.write_pos = end;
        st.frames.push_back(FrameSpan {
            seq,
            start: target_rel,
            end,
            wrapped,
        });
        Ok(seq)
    }

    /// Replay all committed frames after `checkpoint_seq` into an incremental consumer,
    /// retaining at most a single frame buffer at a time and tolerating any torn tail cleanly.
    pub fn replay_each<F>(&self, on_frame: F) -> Result<()>
    where
        F: FnMut(u64, &[u8]) -> Result<()>,
    {
        let mut st = self.state.lock();
        self.scan_frames_locked(&mut st, on_frame)
    }

    /// Replay all committed frames after `checkpoint_seq`, tolerating any torn tail cleanly.
    pub fn replay(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut out = Vec::new();
        self.replay_each(|seq, payload| {
            out.push((seq, payload.to_vec()));
            Ok(())
        })?;
        Ok(out)
    }

    fn ensure_recovered_locked(&self, st: &mut RingState) -> Result<()> {
        if !st.recovered {
            self.scan_frames_locked(st, |_, _| Ok(()))?;
        }
        Ok(())
    }

    fn scan_frames_locked<F>(&self, st: &mut RingState, mut on_frame: F) -> Result<()>
    where
        F: FnMut(u64, &[u8]) -> Result<()>,
    {
        if st.delegated {
            return Err(Error::Conflict(
                "ring lane is delegated to journal::Shard".into(),
            ));
        }
        #[cfg(test)]
        self.scan_passes.fetch_add(1, Ordering::Relaxed);
        let epoch = st.header.epoch;
        let mut rel = st.header.head_offset;
        let mut expected_seq = st.header.checkpoint_seq + 1;
        let mut scanned = 0u64;
        let mut spans = VecDeque::new();
        let mut used = 0u64;
        let mut wrapped_pending = false;
        let mut frame_buf = Vec::new();

        while scanned < self.data_len && rel + PAGE_BYTES as u64 <= self.data_len {
            let mut hdr = [0u8; PAGE_BYTES];
            self.file.read_exact_at(&mut hdr, self.phys_offset(rel))?;
            if &hdr[..8] != Magic::VolumeRingWalFrame.as_bytes() {
                break;
            }
            let frame_epoch = read_u64_be(&hdr[8..16])?;
            let frame_seq = read_u64_be(&hdr[16..24])?;
            let payload_len_u32 = read_u32_be(&hdr[24..28])?;
            if frame_epoch != epoch {
                break;
            }
            if frame_seq == 0 && payload_len_u32 == WRAP_LEN_SENTINEL {
                if !verify_frame_digest(
                    &hdr[..FRAME_HEADER_BYTES],
                    &hdr[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + BLAKE3_TRAILER_LEN],
                ) {
                    break;
                }
                let tail_gap = self.data_len - rel;
                scanned = scanned.saturating_add(tail_gap);
                used = used.saturating_add(tail_gap);
                rel = 0;
                wrapped_pending = true;
                continue;
            }
            if frame_seq != expected_seq || payload_len_u32 == WRAP_LEN_SENTINEL {
                break;
            }
            let payload_len = payload_len_u32 as usize;
            let Ok(padded) = frame_padded_len(payload_len) else {
                break;
            };
            if (padded as u64) > self.data_len - rel {
                break;
            }
            let payload_end = FRAME_HEADER_BYTES + payload_len;
            let payload = if padded == PAGE_BYTES {
                if !verify_frame_digest(
                    &hdr[..payload_end],
                    &hdr[payload_end..payload_end + BLAKE3_TRAILER_LEN],
                ) {
                    break;
                }
                &hdr[FRAME_HEADER_BYTES..payload_end]
            } else {
                frame_buf.resize(padded, 0);
                frame_buf[..PAGE_BYTES].copy_from_slice(&hdr);
                self.file.read_exact_at(
                    &mut frame_buf[PAGE_BYTES..],
                    self.phys_offset(rel + PAGE_BYTES as u64),
                )?;
                if !verify_frame_digest(
                    &frame_buf[..payload_end],
                    &frame_buf[payload_end..payload_end + BLAKE3_TRAILER_LEN],
                ) {
                    break;
                }
                &frame_buf[FRAME_HEADER_BYTES..payload_end]
            };
            #[cfg(test)]
            self.validated_frames.fetch_add(1, Ordering::Relaxed);
            let end = rel + padded as u64;
            on_frame(frame_seq, payload)?;
            spans.push_back(FrameSpan {
                seq: frame_seq,
                start: rel,
                end,
                wrapped: std::mem::take(&mut wrapped_pending),
            });
            used = used.saturating_add(padded as u64);
            scanned = scanned.saturating_add(padded as u64);
            expected_seq = expected_seq.saturating_add(1);
            rel = end;
        }

        st.write_pos = rel;
        st.last_seq = expected_seq - 1;
        st.used_bytes = used;
        st.frames = spans;
        st.recovered = true;
        Ok(())
    }

    /// Checkpoint frames `<= up_to_seq`, optionally compacting into a single replacement snapshot frame.
    pub fn checkpoint(&self, up_to_seq: u64, new_snapshot: Option<&[u8]>) -> Result<()> {
        let mut st = self.state.lock();
        if st.delegated {
            return Err(Error::Conflict(
                "ring lane is delegated to journal::Shard".into(),
            ));
        }
        self.ensure_recovered_locked(&mut st)?;
        if up_to_seq < st.header.checkpoint_seq || up_to_seq > st.last_seq {
            return Err(Error::InvalidArgument(
                "ring WAL checkpoint sequence out of range".into(),
            ));
        }
        if up_to_seq == st.header.checkpoint_seq && new_snapshot.is_none() {
            return Ok(());
        }

        if let Some(snap) = new_snapshot {
            if up_to_seq != st.last_seq {
                return Err(Error::InvalidArgument(
                    "ring WAL snapshot checkpoint must cover all live frames".into(),
                ));
            }
            let snap_padded = frame_padded_len(snap.len())? as u64;
            if snap.len() > self.max_payload_len() {
                return Err(Error::InvalidArgument(
                    "ring WAL snapshot exceeds lane capacity".into(),
                ));
            }
            let snap_rel = st.pick_snapshot_offset(self.data_len, snap_padded)?;
            let next_epoch = st
                .header
                .epoch
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("ring WAL epoch overflow".into()))?;
            let snap_seq = up_to_seq
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("ring WAL sequence overflow".into()))?;
            let mut encoded = RingFrameBuf::default();
            encoded.prepare(snap.len())?.copy_from_slice(snap);
            self.file.write_all_at(
                encoded.seal(next_epoch, snap_seq)?,
                self.phys_offset(snap_rel),
            )?;
            self.file.sync_data()?;

            let next_header = RingWalHeader {
                generation: st.header.generation + 1,
                epoch: next_epoch,
                checkpoint_seq: up_to_seq,
                head_offset: snap_rel,
                tail_offset: snap_rel + snap_padded,
            };
            self.persist_header(&mut st, next_header)?;
            st.write_pos = snap_rel + snap_padded;
            st.last_seq = snap_seq;
            st.used_bytes = snap_padded;
            st.frames.clear();
            st.frames.push_back(FrameSpan {
                seq: snap_seq,
                start: snap_rel,
                end: snap_rel + snap_padded,
                wrapped: false,
            });
            return Ok(());
        }

        if up_to_seq == st.last_seq {
            let next_epoch = st
                .header
                .epoch
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("ring WAL epoch overflow".into()))?;
            let next_header = RingWalHeader {
                generation: st.header.generation + 1,
                epoch: next_epoch,
                checkpoint_seq: up_to_seq,
                head_offset: 0,
                tail_offset: 0,
            };
            self.persist_header(&mut st, next_header)?;
            st.write_pos = 0;
            st.used_bytes = 0;
            st.frames.clear();
            return Ok(());
        }

        let pos = st
            .frames
            .iter()
            .position(|f| f.seq == up_to_seq)
            .ok_or_else(|| Error::InvalidArgument("ring WAL checkpoint target missing".into()))?;
        let new_head = st.frames[pos + 1].start;
        let next_header = RingWalHeader {
            generation: st.header.generation + 1,
            epoch: st.header.epoch,
            checkpoint_seq: up_to_seq,
            head_offset: new_head,
            tail_offset: st.write_pos,
        };
        self.persist_header(&mut st, next_header)?;
        for _ in 0..=pos {
            if let Some(span) = st.frames.pop_front() {
                st.used_bytes = st.used_bytes.saturating_sub(span.end - span.start);
            }
        }
        if let Some(first) = st.frames.front_mut() {
            first.wrapped = false;
        }
        Ok(())
    }

    /// Crash-atomic header rotation: write `next` into the inactive slot and make it durable
    /// before adopting it, so the active header stays the recovery fallback until then.
    fn persist_header(&self, st: &mut RingState, next: RingWalHeader) -> Result<()> {
        let encoded = next.encode()?;
        let target_slot = 1 - st.active_slot;
        let target = self.bounds.offset + target_slot * PAGE_BYTES as u64;
        self.file.write_all_at(&encoded, target)?;
        self.file.sync_data()?;
        st.header = next;
        st.active_slot = target_slot;
        Ok(())
    }

    fn phys_offset(&self, data_rel: u64) -> u64 {
        self.bounds.offset + RING_DATA_OFFSET + data_rel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::{assert_codec_contract, assert_rejects_legacy_json};
    use std::fs::OpenOptions;

    #[test]
    fn ring_wal_header_satisfies_codec_contract() {
        let sample = RingWalHeader {
            generation: 5,
            epoch: 2,
            checkpoint_seq: 42,
            head_offset: 4096,
            tail_offset: 8192,
        };
        assert_codec_contract(&sample, RingWalHeader::encode, RingWalHeader::decode);
        assert_rejects_legacy_json(RingWalHeader::decode);
    }

    #[test]
    fn ring_wal_append_wrap_torn_tail_and_checkpoint_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ring.img");
        let lane_len = 64 * 1024;
        let raw = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        raw.set_len(lane_len)?;
        let file = Arc::new(IoFile::new(raw));
        let bounds = RegionBounds {
            offset: 0,
            len: lane_len,
        };
        let wal = RingWal::format_lane(Arc::clone(&file), bounds)?;

        let mut seqs = Vec::new();
        for i in 0..10u8 {
            seqs.push(wal.append_frame(&[i; 2000])?);
        }
        assert_eq!(seqs, (1..=10).collect::<Vec<_>>());
        wal.checkpoint(8, None)?;

        let s11 = wal.append_frame(&[0xAA; 20_000])?;
        assert_eq!(s11, 11);

        let torn_at = {
            let st = wal.state.lock();
            wal.phys_offset(st.write_pos)
        };
        file.write_all_at(Magic::VolumeRingWalFrame.as_bytes(), torn_at)?;
        drop(wal);

        let reopened = RingWal::open_lane(Arc::clone(&file), bounds, false)?;
        assert_eq!(reopened.scan_passes(), 0);
        assert_eq!(reopened.validated_frames(), 0);
        let replayed = reopened.replay()?;
        assert_eq!(reopened.scan_passes(), 1);
        assert_eq!(reopened.validated_frames(), 3);
        assert_eq!(replayed.len(), 3);
        assert_eq!(replayed[0].0, 9);
        assert_eq!(replayed[1].0, 10);
        assert_eq!(replayed[2], (11, vec![0xAA; 20_000]));

        reopened.checkpoint(11, Some(b"compacted-snap"))?;
        let reopened2 = RingWal::open_lane(file, bounds, false)?;
        assert_eq!(reopened2.scan_passes(), 0);
        assert_eq!(reopened2.replay()?, vec![(12, b"compacted-snap".to_vec())]);
        assert_eq!(reopened2.scan_passes(), 1);
        assert_eq!(reopened2.validated_frames(), 1);
        Ok(())
    }
}
