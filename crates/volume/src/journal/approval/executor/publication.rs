//! Work items and single-use physical lane publication handles for batched approval dispatch.

use std::cell::Cell;

use super::super::{
    ApprovalJournal, BatchItems, BatchRecord, Decision, MAX_BATCH, Payload, Receipt, replay::Lane,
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
    pub(super) undecided_mask: &'a Cell<u8>,
    pub(super) attempted_mask: &'a Cell<u8>,
    pub(super) journal: &'a ApprovalJournal,
}

impl<'a> BatchPublication<'a> {
    pub fn undecided(&self, indices: impl Iterator<Item = usize>) -> Error {
        self.undecided_mask
            .set(indices.fold(0, |mask, i| mask | (1 << i)));
        Error::outcome_unknown("replicated decision pending")
    }
    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.journal.store(), store)
    }

    /// Whether records, given as mutation, descriptor and body, fit now; a checkpoint makes room.
    pub fn has_room<'r>(
        &self,
        records: impl Iterator<Item = (&'r [u8], &'r [u8], &'r [u8])> + Clone,
    ) -> Result<bool> {
        self.lane.has_room(records)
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

    pub fn operation_id(&self, survivor_offset: usize, part: u8) -> Result<u128> {
        self.lane.operation_id_at(survivor_offset, part)
    }

    pub fn origin_identity(&self) -> Result<([u8; 16], u64)> {
        self.lane.origin_identity()
    }

    /// Borrow records from `items` for durable publication, end all mutable borrows before
    /// projection runs, then project from `&items[idx]` and advance visibility.
    pub fn commit_batch<T>(
        self,
        items: &mut BatchItems<T>,
        view: impl FnMut(&mut T) -> BatchRecord<'_>,
        mut project: impl FnMut(usize, &T, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let _gate = self.journal.lock_replication_gate()?;
        let (mask, (published, order)) =
            self.publish_items(items, view, |lane, recs| lane.publish_local(recs))?;
        self.lane
            .project_and_advance(&published, "project", order, |i, p, r| {
                project(i, &items[i], p, r)
            })?;
        self.published_mask.set(mask);
        Ok((self.lane.index, published))
    }

    /// Borrow records from `items` for publication and quorum replication, end all mutable
    /// borrows before tail replay and projection run, then advance visibility.
    pub fn commit_batch_replicated<T>(
        self,
        term: u64,
        items: &mut BatchItems<T>,
        view: impl FnMut(&mut T) -> BatchRecord<'_>,
        after_local_durable: impl FnOnce(usize, &[PublishedRecord]) -> Result<bool>,
        project_committed: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
        mut project: impl FnMut(usize, &T, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let (mask, (published, tail)) = self.publish_items(items, view, |lane, recs| {
            lane.publish_replicated_batch(term, recs)
        })?;
        match after_local_durable(self.lane.index, &published) {
            Ok(true) => {}
            Ok(false) => {
                return Err(self.undecided((0..self.batch_len).filter(|i| mask & (1 << i) != 0)));
            }
            Err(e) => {
                self.journal.fence_with("quorum", &e);
                return Err(Error::outcome_unknown(e.to_string()));
            }
        }
        let _gate = self.journal.lock_replication_gate()?;
        self.lane.project_tail(&tail, project_committed)?;
        self.lane.project_and_advance(
            &published,
            "replica_project",
            tail.final_order,
            |i, p, r| project(i, &items[i], p, r),
        )?;

        self.published_mask.set(mask);
        Ok((self.lane.index, published))
    }

    fn publish_items<T, R>(
        &self,
        items: &mut BatchItems<T>,
        mut view: impl FnMut(&mut T) -> BatchRecord<'_>,
        publish: impl FnOnce(&'a Lane<'a>, &mut [BatchRecord<'_>]) -> Result<R>,
    ) -> Result<(u8, R)> {
        let count = items.len();
        let mut records: [BatchRecord<'_>; MAX_BATCH] = std::array::from_fn(|_| Default::default());
        for (dst, item) in records.iter_mut().zip(items.iter_mut()) {
            *dst = view(item);
        }
        let recs = &mut records[..count];
        let mask = self.validate_records(recs)?;
        self.attempted_mask.set(mask);
        Ok((mask, publish(self.lane, recs)?))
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
