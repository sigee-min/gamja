//! When checkpointed lane payload may be overwritten.
//!
//! A checkpoint leaves no durable row pointing into a lane, so its cursors bound what may be
//! reused. The floor follows them only when (1) a later root is durable, because a reopen may
//! still select the root before the newest one, and (2) every reader that could have seen a
//! retired projection entry has closed. Nothing here waits for either.

use super::ApprovalJournal;
use crate::{Error, Result, Store};
use std::sync::atomic::Ordering;

/// Lane floors waiting for a later durable root and for readers older than `after`.
pub(super) type Armed = Option<([u64; 2], u64)>;

/// Why checkpointed payload is not reusable yet.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReuseHold {
    #[default]
    None,
    /// Old rows still refer into the lanes until metadata space frees; nothing is reused.
    References,
    /// The later root could not be committed, typically for lack of metadata space.
    Barrier,
    /// A read snapshot older than the checkpoint is still open.
    Reader,
    /// The old rows could not be proven; the journal takes no new records.
    Unproven,
    /// Already accepted records exceed the available metadata pages.
    Overcommitted,
}

/// Protected payload bytes and ring size of one lane.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LanePayload {
    pub used: u64,
    pub capacity: u64,
}

impl LanePayload {
    pub fn is_half_full(self) -> bool {
        self.used >= self.capacity / 2
    }
}

impl ApprovalJournal {
    /// Appends and checkpoints are refused while the rows referring into the lanes are unproven.
    pub const REFERENCES_UNPROVEN: &'static str =
        "approval journal is read-only until no durable row refers into it";

    /// Whether this Store's lanes carry the marker that no durable row refers into them.
    pub fn reference_free(&self) -> bool {
        !self
            .lanes
            .iter()
            .any(|lane| lane.unmarked.load(Ordering::Acquire))
    }

    /// Whether records may be appended, checkpointed and led by this replica.
    pub fn writable(&self) -> bool {
        self.reference_free() || self.proven.load(Ordering::Acquire)
    }

    /// The caller read and checked every referring row: take records, with no reuse, until a
    /// later open converts them.
    pub fn serve_unconverted(&self) {
        self.proven.store(true, Ordering::Release);
    }

    pub fn require_writable(&self) -> Result<()> {
        if self.writable() {
            return Ok(());
        }
        Err(Error::ResourceExhausted(Self::REFERENCES_UNPROVEN.into()))
    }

    /// Mark both lanes after the caller has proven that no durable row refers into them.
    /// Writers that predate the marker cannot open a marked lane.
    pub fn publish_reference_free(&self) -> Result<()> {
        self.healthy()?;
        // Admitted like any write: refused, it leaves the old cursor form for a later open.
        self.store().transaction(|tx| {
            for lane in &self.lanes {
                let cut = lane.state()?.checkpointed;
                lane.identity.put_cursor(tx, cut, false)?;
            }
            Ok(())
        })?;
        for lane in &self.lanes {
            lane.unmarked.store(false, Ordering::Release);
        }
        Ok(())
    }

    pub(super) fn lane_payload(&self) -> [LanePayload; 2] {
        self.lanes.each_ref().map(|lane| {
            let (used, capacity) = lane.io.segments.usage();
            LanePayload { used, capacity }
        })
    }

    pub(super) fn reuse_hold(&self) -> ReuseHold {
        if !self.writable() {
            return ReuseHold::Unproven;
        }
        if self.overcommitted() {
            return ReuseHold::Overcommitted;
        }
        if !self.reference_free() {
            return ReuseHold::References;
        }
        match self.hold.load(Ordering::Acquire) {
            1 => ReuseHold::Barrier,
            2 => ReuseHold::Reader,
            _ => ReuseHold::None,
        }
    }

    /// Raise the lane floors as far as is safe now. Cheap when there is nothing to do.
    pub fn release_payload(&self) -> Result<()> {
        self.release_checkpointed(false)
    }

    /// Finish the later root before sampling a stable generation. Readers can
    /// still hold back reuse, but closing them must not require another root.
    pub fn settle_payload_release(&self) -> Result<()> {
        self.release_checkpointed(true)
    }

    fn release_checkpointed(&self, settle: bool) -> Result<()> {
        self.healthy()?;
        if !self.reference_free() {
            return Ok(());
        }
        let Some(mut armed) = self.release.try_lock() else {
            return if settle {
                Err(Error::ResourceExhausted(Self::CHECKPOINT_BUSY.into()))
            } else {
                Ok(())
            };
        };
        let store = self.store();
        let mut checkpointed = [0; 2];
        let mut idle = true;
        for ((tail, lane), visible) in checkpointed.iter_mut().zip(&self.lanes).zip(&self.visible) {
            let state = lane.state()?;
            *tail = state.checkpointed.tail;
            idle &= state.checkpointed.sequence >= visible.load(Ordering::Acquire);
        }
        let (floors, after) = match *armed {
            Some(waiting) if !settle || waiting.0 == checkpointed => waiting,
            _ => {
                if self
                    .lanes
                    .iter()
                    .zip(checkpointed)
                    .all(|(lane, tail)| lane.io.segments.floor() >= tail)
                {
                    self.hold.store(0, Ordering::Release);
                    return Ok(());
                }
                // The cursor moves only after its projection entries are retired, so a reader
                // that saw one holds a generation no newer than this.
                *armed.insert((checkpointed, store.generation()?))
            }
        };
        if store.generation()? <= after {
            // Under load the next checkpoint is the later root; commit one only if it is
            // needed now.
            if !idle && !self.lane_payload().iter().any(|lane| lane.is_half_full()) {
                return Ok(());
            }
            let committed =
                store.transaction(|tx| tx.put(&release_key(&self.lanes), &after.to_be_bytes()));
            if let Err(error) = committed {
                if Store::is_raw_writer_contention(&error) {
                    if settle {
                        return Err(error);
                    }
                    // Another writer's turn; its commit or the next round serves.
                    return Ok(());
                }
                self.hold.store(1, Ordering::Release);
                return Err(error);
            }
        }
        if store
            .min_active_reader_gen()
            .is_some_and(|oldest| oldest <= after)
        {
            self.hold.store(2, Ordering::Release);
            return Ok(());
        }
        // Log readers hold the scan lock for their whole read.
        let Ok(_scan) = self.scan.try_lock() else {
            return Ok(());
        };
        for (lane, floor) in self.lanes.iter().zip(floors) {
            lane.io.segments.raise_floor(floor);
        }
        *armed = None;
        self.hold.store(0, Ordering::Release);
        Ok(())
    }
}

fn release_key(lanes: &[crate::journal::Shard; 2]) -> [u8; 29] {
    let mut key = *b"\x80volume/approval-release/\x00\x00\x00\x00";
    let mut ids = lanes.each_ref().map(|lane| lane.identity.shard);
    ids.sort_unstable();
    key[25..27].copy_from_slice(&ids[0].to_be_bytes());
    key[27..].copy_from_slice(&ids[1].to_be_bytes());
    key
}
