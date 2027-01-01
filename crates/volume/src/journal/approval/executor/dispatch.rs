//! Batched worker dispatch, outcome reconciliation, and unsettled-batch fencing guard.

use std::{
    cell::Cell,
    time::{Duration, Instant},
};

use super::super::{BatchItems, MAX_BATCH, Receipt, replay::Lane};
use super::{BatchOutcomes, BatchPublication, Executor, Work};
use crate::{
    Error, Result,
    fault::{WritePhase, must_fence},
};

enum DispatchPlan<D> {
    Barrier(Receipt, D),
    Mutations(BatchItems<(Receipt, D)>),
}

struct UnsettledBatch<'a, F, D, const SLOTS: usize> {
    executor: &'a Executor<F, D, SLOTS>,
    receipts: [Option<Receipt>; MAX_BATCH],
    len: usize,
    armed: bool,
}

impl<F, D, const SLOTS: usize> Drop for UnsettledBatch<'_, F, D, SLOTS> {
    fn drop(&mut self) {
        if self.armed {
            let mut footprints: [Option<Result<Option<F>>>; MAX_BATCH] =
                std::array::from_fn(|_| None);
            self.executor.journal.fence();
            let Ok(mut schedule) = self.executor.schedule.lock() else {
                self.executor.notify_all();
                return;
            };
            schedule.closed = true;
            for (idx, receipt) in self.receipts[..self.len].iter().enumerate() {
                if let Some(receipt) = receipt {
                    footprints[idx] = Some(schedule.finish(*receipt));
                }
            }
            self.executor.notify_all();
            drop(schedule);
            drop(footprints);
        }
    }
}

impl<F, D, const SLOTS: usize> Executor<F, D, SLOTS> {
    /// Called by a bounded background worker. Dispatches either 1 barrier or
    /// 1..=MAX_BATCH mutually non-conflicting mutations on one physical lane.
    /// Deliver returned outcomes to requesters after this function returns, once
    /// all footprints and the lane have been released.
    pub fn dispatch_batch<T>(
        &self,
        wait: Duration,
        run: impl FnOnce(Work<'_, D>) -> BatchOutcomes<T>,
    ) -> Result<Option<BatchOutcomes<T>>> {
        let Some((plan, lane)) = self.claim_next_work(wait)? else {
            return Ok(None);
        };
        let mut receipts = [None; MAX_BATCH];
        let count = match &plan {
            DispatchPlan::Barrier(receipt, _) => {
                receipts[0] = Some(*receipt);
                1
            }
            DispatchPlan::Mutations(batch) => {
                for (idx, (receipt, _)) in batch.iter().enumerate() {
                    receipts[idx] = Some(*receipt);
                }
                batch.len()
            }
        };
        let mut unsettled = UnsettledBatch {
            executor: self,
            receipts,
            len: count,
            armed: true,
        };
        let is_mutation = lane.is_some();
        let published_mask = Cell::new(0u8);
        let undecided_mask = Cell::new(0u8);
        let attempted_mask = Cell::new(0u8);
        let work = match (plan, lane.as_ref()) {
            (DispatchPlan::Mutations(batch), Some(lane)) => Work::Mutations(
                batch,
                BatchPublication {
                    lane,
                    batch_len: count,
                    published_mask: &published_mask,
                    undecided_mask: &undecided_mask,
                    attempted_mask: &attempted_mask,
                    journal: &self.journal,
                },
            ),
            (DispatchPlan::Barrier(receipt, decision), None) => Work::Barrier(receipt, decision),
            _ => {
                return Err(Error::OutcomeUnknown(
                    "invalid approval dispatch state".into(),
                ));
            }
        };

        let mut outcomes = run(work);
        let expected = &receipts[..count];
        if outcomes.len() != count
            || outcomes
                .iter()
                .enumerate()
                .any(|(idx, (receipt, _))| Some(*receipt) != expected[idx])
        {
            self.journal.fence();
            let mut failed = BatchOutcomes::new();
            for receipt in expected.iter().flatten() {
                failed.push((
                    *receipt,
                    Err(Error::OutcomeUnknown(
                        "approval worker returned mismatched batch outcomes".into(),
                    )),
                ));
            }
            return Ok(Some(failed));
        }

        let (published, attempted) = (published_mask.get(), attempted_mask.get());
        for idx in 0..count {
            let bit = 1u8 << idx;
            let phase = item_phase(is_mutation, published & bit != 0, attempted & bit != 0);
            match &outcomes[idx].1 {
                Ok(_) if is_mutation && phase != WritePhase::Published => {
                    outcomes[idx].1 = Err(Error::Conflict(
                        "approval worker returned without publishing".into(),
                    ));
                }
                Ok(_) => {}
                Err(error) => {
                    if must_fence(error, phase)
                        && !(undecided_mask.get() & bit != 0
                            && matches!(error, Error::OutcomeUnknown(_)))
                    {
                        self.journal.fence_with("reconcile", error);
                    }
                    if phase == WritePhase::Published {
                        outcomes[idx].1 = Err(Error::OutcomeUnknown(
                            format!("worker failed after approval: {error}").into(),
                        ));
                    }
                }
            }
        }
        if let Err(fence_error) = self.journal.healthy() {
            for idx in 0..count {
                let bit = 1u8 << idx;
                if (!is_mutation || (attempted & bit != 0) || outcomes[idx].1.is_ok())
                    && !matches!(outcomes[idx].1, Err(Error::OutcomeUnknown(_)))
                {
                    outcomes[idx].1 = Err(Error::OutcomeUnknown(fence_error.to_string().into()));
                }
            }
            // Drop `unsettled` armed to fence queued successors and release all batch footprints.
            return Ok(Some(outcomes));
        }

        let mut footprints: [Option<Option<F>>; MAX_BATCH] = std::array::from_fn(|_| None);
        let mut schedule = self.lock()?;
        for (idx, receipt) in expected.iter().enumerate() {
            let receipt = receipt
                .ok_or_else(|| Error::OutcomeUnknown("missing approval batch receipt".into()))?;
            footprints[idx] = Some(schedule.finish(receipt)?);
        }
        // Release the lane and signal waiters under the same schedule lock.
        drop(lane);
        unsettled.armed = false;
        self.notify_all();
        drop(schedule);
        drop(footprints);
        Ok(Some(outcomes))
    }

    fn claim_next_work(
        &self,
        wait: Duration,
    ) -> Result<Option<(DispatchPlan<D>, Option<Lane<'_>>)>> {
        let started = Instant::now();
        let mut schedule = self.lock()?;
        loop {
            self.journal.healthy()?;
            if schedule.closed && schedule.active == 0 {
                return Ok(None);
            }
            if let Some(next_is_barrier) = schedule.next_is_barrier() {
                if next_is_barrier {
                    if let Some((receipt, decision)) = schedule.take_barrier() {
                        return Ok(Some((DispatchPlan::Barrier(receipt, decision), None)));
                    }
                } else {
                    match self.journal.claim_lane() {
                        Ok((lane, free_slots)) => {
                            let mutations = schedule.take_mutation_batch(free_slots);
                            if !mutations.is_empty() {
                                return Ok(Some((DispatchPlan::Mutations(mutations), Some(lane))));
                            }
                            drop(lane);
                        }
                        Err(Error::ResourceExhausted(_)) => {
                            if let Some((receipt, decision)) = schedule.take_barrier() {
                                return Ok(Some((DispatchPlan::Barrier(receipt, decision), None)));
                            }
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            let remaining = wait.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Ok(None);
            }
            schedule = self
                .changed
                .wait_timeout(schedule, remaining)
                .map_err(|_| self.poisoned())?
                .0;
        }
    }
}

/// Write phase a worker outcome reached, as observed through its publication handle.
///
/// A mutation is `Published` once its lane publication succeeded and `Staged` once a
/// publication was attempted (payload bytes may be on disk). Barriers never hold a
/// publication handle: their durable effects commit through Store transactions,
/// which fence the Store themselves (and `healthy()` then reports that), so the
/// executor judges a barrier outcome as an `Admission`-phase result.
pub(super) fn item_phase(is_mutation: bool, published: bool, attempted: bool) -> WritePhase {
    if is_mutation && published {
        WritePhase::Published
    } else if is_mutation && attempted {
        WritePhase::Staged
    } else {
        WritePhase::Admission
    }
}
