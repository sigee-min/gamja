//! Work items and single-use physical lane publication handles for batched approval dispatch.

use std::cell::Cell;

use super::super::{
    ApprovalJournal, BatchItems, BatchRecord, Decision, Payload, Receipt, replay::Lane,
};
use crate::{
    Error, Result,
    journal::{PublishedRecord, Record},
};

/// Per-item results returned by one batched dispatch cycle.
pub type BatchOutcomes<T> = BatchItems<(Receipt, Result<T>)>;

/// One worker owns either a single barrier or a batch of 1..=MAX_BATCH mutually
/// non-conflicting mutations on one physical lane until all outcomes settle.
pub enum Work<'a, D> {
    Barrier(Receipt, D),
    Mutations(BatchItems<(Receipt, D)>, BatchPublication<'a>),
}

/// Single-use reservation for one physical approval lane committing a batch of 1..=MAX_BATCH items.
pub struct BatchPublication<'a> {
    pub(super) lane: &'a Lane<'a>,
    pub(super) batch_len: usize,
    pub(super) published_mask: &'a Cell<u8>,
    pub(super) attempted_mask: &'a Cell<u8>,
    pub(super) journal: &'a ApprovalJournal,
}

impl BatchPublication<'_> {
    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.journal.store(), store)
    }

    pub fn healthy(&self) -> Result<()> {
        self.journal.healthy()
    }

    pub fn fence_admission(&self, error: &Error) {
        self.journal.fence_with("admission", error);
    }

    pub fn fence(&self) {
        self.journal.fence();
    }

    /// Derive the deterministic operation identity for survivor `survivor_offset` (0..K)
    /// while this lane is exclusively reserved.
    pub fn operation_id(&self, survivor_offset: usize, part: u8) -> Result<u128> {
        self.lane.operation_id_at(survivor_offset, part)
    }

    /// Return the reserved lane's `(origin_incarnation, first_origin_sequence)` pair matching
    /// [`Self::operation_id`] so secondary-shard Tier-1 replication preserves exact operation IDs.
    pub fn origin_identity(&self) -> Result<([u8; 16], u64)> {
        self.lane.origin_identity()
    }

    /// Persist all surviving mutations in one contiguous group-commit batch (one proof barrier)
    /// and project every durable record into the caller's read views before advancing visibility.
    pub fn commit_batch(
        self,
        records: &mut [BatchRecord<'_>],
        project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        self.publish_validated(records, |lane, recs| lane.approve_batch(recs, project))
    }

    /// Persist surviving mutations with `GJA2` replicated headers, invoke `after_local_durable`
    /// BEFORE projecting into read views or advancing `visible[lane]`, and fence with
    /// `OutcomeUnknown` if replication fails.
    ///
    /// Once the hook reached quorum, `project_committed` projects the uncommitted log tail held
    /// before the batch (committed with it), then `project` projects the batch itself.
    pub fn commit_batch_replicated(
        self,
        term: u64,
        records: &mut [BatchRecord<'_>],
        after_local_durable: impl FnOnce(usize, &[PublishedRecord]) -> Result<()>,
        project_committed: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
        project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        self.publish_validated(records, |lane, recs| {
            lane.approve_batch_replicated(
                term,
                recs,
                after_local_durable,
                project_committed,
                project,
            )
        })
    }

    fn publish_validated(
        self,
        records: &mut [BatchRecord<'_>],
        approve: impl FnOnce(&Lane<'_>, &mut [BatchRecord<'_>]) -> Result<(usize, Vec<PublishedRecord>)>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let mask = self.validate_records(records)?;
        self.attempted_mask.set(mask);
        // The lane applies the fence policy for every phase it passes through, so a
        // failed approval has already fenced the journal whenever that is required.
        let result = approve(self.lane, records);
        if result.is_ok() {
            self.published_mask.set(mask);
        }
        result
    }

    fn validate_records(&self, records: &[BatchRecord<'_>]) -> Result<u8> {
        if records.is_empty() || records.len() > self.batch_len {
            return Err(Error::InvalidArgument(
                "approval batch publication exceeds reserved work".into(),
            ));
        }
        let mut mask = 0u8;
        for record in records.iter() {
            if record.batch_index >= self.batch_len {
                return Err(Error::InvalidArgument(
                    "approval batch item index out of bounds".into(),
                ));
            }
            let bit = 1u8 << record.batch_index;
            if mask & bit != 0 {
                return Err(Error::InvalidArgument(
                    "duplicate approval batch item index".into(),
                ));
            }
            mask |= bit;
        }
        Ok(mask)
    }
}
