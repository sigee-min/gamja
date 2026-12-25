//! Tree pages held for journal records whose rows the tree does not hold yet.
//!
//! One claim per record, from before its append until the projection or the checkpoint that
//! writes its rows. It lives in memory; an open and a truncation count it again from the lanes.

use super::{ApprovalJournal, Decision, log::durable_streams, merge::merge};
use crate::journal::{PublishedRecord, SLOTS, approval::MAX_BATCH};
use crate::{Error, PageReserve, Result};
use std::sync::{OnceLock, atomic::Ordering};

/// What one record adds to the tree, and whether its projection or its checkpoint writes it.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecordPages {
    pub pages: u64,
    pub at_projection: bool,
}

/// The owner's estimate from a decision and its payload length. It may read the Store's
/// current state: each record remembers what was claimed for it.
pub type PageCost = Box<dyn Fn(&Decision<'_>, u64) -> RecordPages + Send + Sync>;

struct Held {
    reserve: PageReserve,
    /// Claimed pages of each uncheckpointed record, by lane and sequence.
    records: [[u64; SLOTS as usize]; 2],
}

impl Held {
    fn record(&mut self, lane: usize, sequence: u64) -> &mut u64 {
        &mut self.records[lane][(sequence % SLOTS) as usize]
    }
}

#[derive(Default)]
pub(super) struct Ledger(OnceLock<(PageCost, parking_lot::Mutex<Held>)>);

/// Pages of an append, released again unless the records are published.
pub(super) struct Claim<'a> {
    journal: &'a ApprovalJournal,
    records: [u64; MAX_BATCH],
}

impl Claim<'_> {
    pub(super) fn keep(mut self, lane: usize, published: &[PublishedRecord]) {
        if let Some((_, held)) = self.journal.pages.0.get() {
            let mut held = held.lock();
            for (record, pages) in published.iter().zip(&mut self.records) {
                *held.record(lane, record.sequence()) = std::mem::take(pages);
            }
        }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if let Some((_, held)) = self.journal.pages.0.get() {
            let pages = self.records.iter().sum();
            held.lock().reserve.release(pages);
        }
    }
}

fn decision(mutation: &[u8]) -> Decision<'_> {
    Decision {
        order: 0,
        epoch: 0,
        term: 0,
        origin: None,
        mutation,
    }
}

impl ApprovalJournal {
    /// Name the estimate and claim the pages of every record the lanes already hold.
    pub fn claim_pages_with(&self, cost: PageCost) -> Result<()> {
        let held = Held {
            reserve: self.store().reserve_pages(0)?,
            records: [[0; SLOTS as usize]; 2],
        };
        if self.pages.0.set((cost, held.into())).is_err() {
            return Err(Error::Conflict("journal page cost is already set".into()));
        }
        self.recount_pages()
    }

    /// Claim what the lanes hold now. Accepted records are claimed whatever the limit is.
    pub(super) fn recount_pages(&self) -> Result<()> {
        let Some((cost, held)) = self.pages.0.get() else {
            return Ok(());
        };
        let projected = self.projected.load(Ordering::Acquire);
        let mut records = [[0; SLOTS as usize]; 2];
        let mut total = 0u64;
        merge(
            &mut durable_streams(&self.lanes)?,
            usize::MAX,
            |payload, record, decision| {
                let cost = cost(&decision, record.payload_bytes());
                if !cost.at_projection || decision.order > projected {
                    records[payload.lane()][(record.sequence() % SLOTS) as usize] = cost.pages;
                    total = total.saturating_add(cost.pages);
                }
                Ok(true)
            },
        )?;
        let mut held = held.lock();
        held.records = records;
        held.reserve.set_accepted(total);
        Ok(())
    }

    /// The one gate before an append: a journal awaiting recovery and pages that cannot be
    /// claimed refuse here, before anything is written.
    pub(super) fn claim_pages<'r>(
        &self,
        records: impl Iterator<Item = (&'r [u8], u64)>,
    ) -> Result<Claim<'_>> {
        self.require_writable()?;
        let mut claim = Claim {
            journal: self,
            records: [0; MAX_BATCH],
        };
        let Some((cost, held)) = self.pages.0.get() else {
            return Ok(claim);
        };
        let mut pages = [0; MAX_BATCH];
        for (slot, (mutation, bytes)) in pages.iter_mut().zip(records) {
            *slot = cost(&decision(mutation), bytes).pages;
        }
        let total = pages.iter().sum();
        if total != 0 {
            self.store().reclaim_pages_if_short()?;
            held.lock()
                .reserve
                .grow(total)
                .map_err(|_| Self::checkpoint_space_exhausted(Self::PAGES_NEED_CHECKPOINT_SPACE))?;
            claim.records = pages;
        }
        Ok(claim)
    }

    /// False only while a checkpoint may free the pages these records need: it returns
    /// claims, and applying a removal returns pages.
    pub(super) fn has_page_room<'r>(
        &self,
        records: impl Iterator<Item = (&'r [u8], u64)>,
    ) -> Result<bool> {
        let Some((cost, held)) = self.pages.0.get() else {
            return Ok(true);
        };
        let pages = records
            .map(|(mutation, bytes)| cost(&decision(mutation), bytes).pages)
            .sum();
        self.store().reclaim_pages_if_short()?;
        if held.lock().reserve.fits(pages) {
            return Ok(true);
        }
        for (lane, visible) in self.lanes.iter().zip(&self.visible) {
            if visible.load(Ordering::Acquire) > lane.state()?.checkpointed.sequence {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Keep the record covered until its write succeeds. A WAL append takes
    /// its own share at durability. On failure the record keeps the rest.
    pub(super) fn project_with_pages(
        &self,
        lane: usize,
        record: &crate::journal::Record,
        mutation: &[u8],
        apply: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let Some((cost, held)) = self.pages.0.get() else {
            return apply();
        };
        if !cost(&decision(mutation), record.payload_bytes()).at_projection {
            return apply();
        }
        let reserve = {
            let mut held = held.lock();
            let pages = std::mem::take(held.record(lane, record.sequence()));
            held.reserve.split(pages)
        };
        reserve.project(apply, |rest| {
            let mut held = held.lock();
            *held.record(lane, record.sequence()) = rest.pages();
            held.reserve.merge(rest);
        })
    }

    /// The tree holds the rows of `first..=last` of `lane`, or nothing will write them.
    pub(super) fn release_pages(&self, lane: usize, first: u64, last: u64) {
        if let Some((_, held)) = self.pages.0.get() {
            let mut held = held.lock();
            let pages = (first..=last)
                .map(|sequence| std::mem::take(held.record(lane, sequence)))
                .sum();
            held.reserve.release(pages);
        }
    }
}
