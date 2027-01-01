//! Bounded batched dispatch from admission through durable group commit and projection.

mod dispatch;
mod publication;
#[cfg(test)]
mod tests;

pub use publication::{BatchOutcomes, BatchPublication, Work};

#[cfg(test)]
use super::BatchRecord;
use super::{
    Access, ApprovalJournal, Charge, Checkpoint, Decision, Payload, Receipt, ReplicatedRecord,
    Schedule, check_footprint,
};
use crate::{Error, Result, Transaction, budget::MemoryLease, journal::Record};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fence for approval executor.
use std::{
    ops::Deref,
    sync::{Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const BARRIER_POLL: Duration = Duration::from_millis(50);
/// A barrier that waited this long gives up and releases its place.
const BARRIER_WAIT: Duration = Duration::from_secs(30);

/// An inline barrier that holds its registered footprint until dropped without
/// occupying a physical approval lane or dispatch worker.
pub struct BarrierGuard<'a, F, D, const SLOTS: usize> {
    executor: &'a Executor<F, D, SLOTS>,
    receipt: Receipt,
}

impl<F, D, const SLOTS: usize> BarrierGuard<'_, F, D, SLOTS> {
    pub fn receipt(&self) -> Receipt {
        self.receipt
    }

    /// Turn the active barrier into a preparing decision of the same entry.
    /// The caller now owns the receipt: it must prepare or cancel it. The
    /// entry stays until this guard is dropped as well, so what the caller
    /// does with the decision is ordered before every conflicting entry.
    pub fn decide(&self) -> Result<Receipt> {
        self.executor.lock()?.convert(self.receipt)?;
        Ok(self.receipt)
    }
}

impl<F, D, const SLOTS: usize> Drop for BarrierGuard<'_, F, D, SLOTS> {
    fn drop(&mut self) {
        let Ok(mut schedule) = self.executor.schedule.lock() else {
            self.executor.journal.fence();
            self.executor.notify_all();
            return;
        };
        // A cancelled decision has already left.
        let footprint = schedule.let_go(self.receipt);
        self.executor.notify_all();
        drop(schedule);
        drop(footprint);
    }
}

/// Fixed worker storage is charged to the Store. Deep footprint and payload
/// storage remains covered by the ingress request credits carried by F and D.
pub struct Executor<F, D, const SLOTS: usize> {
    journal: ApprovalJournal,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    schedule: Mutex<Schedule<F, D, SLOTS>>,
    changed: Condvar,
    barrier_changed: Condvar,
    _memory: MemoryLease,
}

impl<F, D, const SLOTS: usize> Deref for Executor<F, D, SLOTS> {
    type Target = ApprovalJournal;

    fn deref(&self) -> &Self::Target {
        &self.journal
    }
}

impl<F, D, const SLOTS: usize> Executor<F, D, SLOTS> {
    pub fn new(journal: ApprovalJournal) -> Result<Self> {
        let schedule = Schedule::new(0, journal.store().limits().max_transfer_bytes)?;
        let slots = std::mem::size_of_val(&*schedule.entries);
        let memory = journal
            .store()
            .reserve_memory(std::mem::size_of::<Self>() + slots)?;
        Ok(Self {
            journal,
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            schedule: Mutex::new(schedule),
            changed: Condvar::new(),
            barrier_changed: Condvar::new(),
            _memory: memory,
        })
    }

    pub fn register<R: Ord>(&self, footprint: F, charge: Charge) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        check_footprint(footprint.as_ref())?;
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        if schedule.closed || self.journal.store().is_draining() {
            return Err(Error::ResourceExhausted(
                "approval Store admission is closed".into(),
            ));
        }
        schedule.register_canonical(footprint, charge)
    }

    pub fn prepared(&self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, false)
    }

    /// A barrier has a footprint and an outcome, but produces no journal record.
    pub fn barrier(&self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, true)
    }

    fn prepare(&self, receipt: Receipt, decision: D, barrier: bool) -> Result<()> {
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        schedule.prepare(receipt, decision, barrier)?;
        self.changed.notify_one();
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        if let Some(wake) = super::DISPATCH.with_borrow(Clone::clone) {
            drop(schedule);
            wake();
        }
        Ok(())
    }

    pub fn cancel(&self, receipt: Receipt) -> Result<(F, Option<D>)> {
        let mut schedule = self.lock()?;
        let canceled = schedule.cancel(receipt)?;
        self.notify_all();
        Ok(canceled)
    }

    /// Fence new receipts while allowing already admitted bodies to settle.
    pub fn close_admission(&self) -> Result<()> {
        let mut schedule = self.lock()?;
        schedule.closed = true;
        self.notify_all();
        Ok(())
    }

    /// Includes receipts registered before their dispatch worker takes the lane.
    pub fn is_idle(&self) -> Result<bool> {
        Ok(self.lock()?.active == 0)
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        let schedule = self.lock()?;
        Ok(schedule.closed && schedule.active == 0)
    }

    /// Register a canonical footprint and wait inline until all conflicting
    /// predecessors settle, then hold the footprint until the guard drops.
    pub fn enter_barrier<R: Ord>(
        &self,
        footprint: F,
        charge: Charge,
    ) -> Result<BarrierGuard<'_, F, D, SLOTS>>
    where
        F: AsRef<[Access<R>]>,
    {
        check_footprint(footprint.as_ref())?;
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        if schedule.closed || self.journal.store().is_draining() {
            return Err(Error::ResourceExhausted(
                "approval Store admission is closed".into(),
            ));
        }
        let receipt = schedule.register_barrier_waiting(footprint, charge)?;
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        if let Some(seen) = super::ARRIVAL.with_borrow(Clone::clone) {
            seen();
        }
        let started = Instant::now();
        loop {
            if let Err(error) = self.journal.healthy() {
                let canceled = schedule.cancel(receipt);
                self.notify_all();
                drop(schedule);
                drop(canceled);
                return Err(error);
            }
            if schedule.try_activate_barrier(receipt)? {
                return Ok(BarrierGuard {
                    executor: self,
                    receipt,
                });
            }
            if started.elapsed() >= BARRIER_WAIT {
                let canceled = schedule.cancel(receipt);
                self.notify_all();
                drop(schedule);
                drop(canceled);
                return Err(Error::ResourceExhausted(
                    "approval wait exceeded its bound".into(),
                ));
            }
            schedule = self
                .barrier_changed
                .wait_timeout(schedule, BARRIER_POLL)
                .map_err(|_| self.poisoned())?
                .0;
        }
    }

    /// Durably append a pre-ordered Tier 1 replicated batch onto lane 0 without projecting it
    /// (see [`ApprovalJournal::append_replicated`]).
    pub fn append_replicated(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        let result = self.journal.append_replicated(records);
        if result.is_ok()
            && let Ok(_schedule) = self.schedule.lock()
        {
            self.notify_all();
        }
        result
    }

    /// Project committed records through `order` (see [`ApprovalJournal::project_through`]).
    pub fn project_through(
        &self,
        order: u64,
        project: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<u64> {
        let before = self.journal.projected_order();
        let projected = self.journal.project_through(order, project)?;
        if projected > before
            && let Ok(_schedule) = self.schedule.lock()
        {
            self.notify_all();
        }
        Ok(projected)
    }

    /// A fenced owner cannot execute more work. Return commands that never
    /// reached a lane so the server can complete their waiting clients.
    pub fn reject_undispatched(&self, mut reject: impl FnMut(D)) {
        let mut pending: [Option<(F, Option<D>)>; SLOTS] = std::array::from_fn(|_| None);
        {
            let Ok(mut schedule) = self.schedule.lock() else {
                self.journal.fence();
                self.notify_all();
                return;
            };
            if self.journal.healthy().is_ok() {
                return;
            }
            schedule.closed = true;
            for (index, destination) in pending.iter_mut().enumerate() {
                let Some(entry) = &schedule.entries[index] else {
                    continue;
                };
                if matches!(
                    entry.phase,
                    super::Phase::Running | super::Phase::Settling | super::Phase::BarrierWaiting
                ) {
                    continue;
                }
                let receipt = entry.receipt;
                if let Ok(cancelled) = schedule.cancel(receipt) {
                    *destination = Some(cancelled);
                }
            }
            self.notify_all();
        }
        for (_, decision) in pending.into_iter().flatten() {
            if let Some(decision) = decision {
                reject(decision);
            }
        }
    }

    pub fn checkpoint<'store>(
        &'store self,
        maximum: usize,
        mut apply: impl FnMut(
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<Transaction<'store>>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.checkpoint_prepared(
            maximum,
            |_| Ok(()),
            |_, tx, payload, record, decision| {
                apply(tx, payload, record, decision).map(|tx| (tx, true))
            },
            retire,
        )
    }

    /// Capture prerequisites before entering COW. Returning `false` with the
    /// unchanged transaction commits the preceding records and leaves this one pending.
    pub fn checkpoint_prepared<'store, C>(
        &'store self,
        maximum: usize,
        prepare: impl FnOnce([u64; 2]) -> Result<C>,
        apply: impl FnMut(
            &C,
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<(Transaction<'store>, bool)>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        let result = self
            .journal
            .checkpoint_prepared(maximum, prepare, apply, retire);
        if result.is_ok() {
            // The checkpoint stands whether or not reuse can follow; `hold` reports why not.
            let _ = self.journal.release_payload();
        }
        let _schedule = self.lock()?;
        self.notify_all();
        result
    }

    /// An exclusively borrowed executor cannot admit work while its Store is
    /// draining. Refuse to abandon queued, preparing, or uncheckpointed work.
    pub fn drain(&mut self, timeout: Duration) -> Result<u64> {
        self.require_checkpointed_idle()?;
        self.journal.store().drain(timeout)
    }

    fn require_checkpointed_idle(&self) -> Result<()> {
        if !self.is_idle()? {
            return Err(Error::Conflict(
                "shared GC requires an idle approval executor".into(),
            ));
        }
        self.journal.require_checkpointed()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Schedule<F, D, SLOTS>>> {
        self.schedule.lock().map_err(|_| self.poisoned())
    }

    fn notify_all(&self) {
        self.changed.notify_all();
        self.barrier_changed.notify_all();
    }

    fn poisoned(&self) -> Error {
        self.journal.fence();
        self.notify_all();
        Error::OutcomeUnknown("approval executor lost its schedule; reopen the Store".into())
    }
}
