//! A lane incarnation names one origin stream. Authority terms order successive
//! leadership epochs, including a sequence reused after suffix truncation.
//! A visible proof holds the origin alongside its effects until checkpoint.
//! The fixed ring below only indexes those proofs. Replaying the committed
//! secondary tail reconstructs it before GJS1 redelivery. Eager projections
//! (TKV1) also write the same cursor in their own atomic Store commit, so a
//! crash before visibility cannot repeat a conditional or unconditional edit.
//! Checkpoint advances the cursor with deferred effects before retiring proofs.
//! Neither retirement nor truncation of invisible entries can lower the cursor.

use super::{ApprovalJournal, Decision};
use crate::{Error, Result, Store, Transaction, journal::SLOTS};

const PREFIX: &[u8] = b"\x80volume/approval-origin/";
const KEY_LEN: usize = PREFIX.len() + 16;
const POSITION_BYTES: usize = 2 * size_of::<u64>();

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct ProjectionOrigin {
    pub(super) lane: [u8; 16],
    position: [u8; POSITION_BYTES],
}

impl ProjectionOrigin {
    pub fn new(lane: [u8; 16], sequence: u64, term: u64) -> Result<Self> {
        if lane == [0; 16] || sequence == 0 || term == 0 {
            return Err(Error::corruption("invalid approval origin"));
        }
        let mut position = [0; POSITION_BYTES];
        position[..8].copy_from_slice(&term.to_be_bytes());
        position[8..].copy_from_slice(&sequence.to_be_bytes());
        Ok(Self { lane, position })
    }

    pub fn from_decision(decision: &Decision<'_>) -> Result<Option<Self>> {
        decision
            .origin
            .map(|(lane, sequence)| Self::new(lane, sequence, decision.term))
            .transpose()
    }

    pub(crate) fn is_cursor(op: &crate::KvOp<'_>) -> bool {
        matches!(op, crate::KvOp::Put(key, value) if key.starts_with(PREFIX) && key.len() == KEY_LEN && value.len() == POSITION_BYTES)
    }

    pub(super) fn add_growth(growth: &mut crate::tree::Growth) {
        growth.add(KEY_LEN, Some(POSITION_BYTES), 1);
    }

    pub fn max_pages() -> usize {
        crate::tree::max_appended_pages([(KEY_LEN, Some(POSITION_BYTES))])
    }

    pub fn key(&self) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[..PREFIX.len()].copy_from_slice(PREFIX);
        key[PREFIX.len()..].copy_from_slice(&self.lane);
        key
    }

    pub fn value(&self) -> &[u8; POSITION_BYTES] {
        &self.position
    }

    fn covered(&self, value: &[u8]) -> Result<bool> {
        let cursor: [u8; POSITION_BYTES] = model::binary::read_bytes(value)?;
        if value.len() != POSITION_BYTES || cursor[..8] == [0; 8] || cursor[8..] == [0; 8] {
            return Err(Error::corruption("invalid approval origin cursor"));
        }
        Ok(cursor >= self.position)
    }

    pub fn persisted(&self, store: &Store) -> Result<bool> {
        Ok(store
            .read_projection_value(&self.key(), |v| self.covered(v))?
            .unwrap_or(false))
    }

    pub(super) fn needs_checkpoint(
        &self,
        tx: &Transaction<'_>,
        pending: Option<&Self>,
    ) -> Result<bool> {
        if let Some(previous) = pending {
            return Ok(previous.position < self.position);
        }
        Ok(!tx
            .get_committed(&self.key())?
            .as_deref()
            .map(|v| self.covered(v))
            .transpose()?
            .unwrap_or(false))
    }

    /// Logical Store cost of persisting this cursor alongside approved edits.
    pub const WRITE_COST: crate::budget::WriteCost = crate::budget::WriteCost {
        operations: 1,
        bytes: KEY_LEN + POSITION_BYTES,
    };
}

pub(super) type ProofIndex = [[Option<ProjectionOrigin>; SLOTS as usize]; 2];

impl ApprovalJournal {
    pub(super) fn index_origin(
        &self,
        lane: usize,
        sequence: u64,
        origin: Option<ProjectionOrigin>,
    ) {
        self.origins.lock()[lane][(sequence % SLOTS) as usize] = origin;
    }

    pub fn has_origin(&self, origin: ProjectionOrigin) -> Result<bool> {
        // Check the proof first. Retirement clears it only after publishing
        // the Store cursor, so racing a checkpoint cannot miss both.
        if self
            .origins
            .lock()
            .iter()
            .flatten()
            .flatten()
            .any(|held| held.lane == origin.lane && held.position >= origin.position)
        {
            return Ok(true);
        }
        origin.persisted(self.store())
    }
}
