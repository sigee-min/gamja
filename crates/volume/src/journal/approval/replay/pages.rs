//! Claims follow a decision from admission to its projection or checkpoint.
//! A routed decision and its local proof share the same claim by origin.

use super::{ApprovalJournal, Decision, ProjectionOrigin, log::durable_streams, merge::merge};
use crate::journal::{
    PublishedRecord, SLOTS,
    approval::MAX_BATCH,
    format::{CHECKPOINT_KEY_BYTES, CURSOR_VALUE_BYTES},
};
use crate::{
    Error, PageReserve, Result,
    tree::{
        Growth,
        demand::{Demand, Plan},
    },
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, Weak, atomic::Ordering},
};

struct Routed {
    reserve: Mutex<PageReserve>,
    at_projection: bool,
}
type Credit = Arc<Routed>;

#[derive(Default)]
pub struct RecordPages {
    pages: u64,
    plan: Option<Box<(u64, Plan)>>,
    origin: Option<ProjectionOrigin>,
    at_projection: bool,
    routed: Option<Credit>,
    recovered: bool,
    awaiting_router: bool,
}

impl RecordPages {
    pub fn local(
        store: &crate::Store,
        mut growth: Growth,
        at_projection: bool,
        mut edits: Vec<(&[u8], Option<usize>)>,
    ) -> Result<Self> {
        ProjectionOrigin::add_growth(&mut growth);
        Ok(Self {
            pages: store.growth_pages(&growth)?,
            plan: if edits.is_empty() {
                None
            } else {
                Some(Box::new(store.approval_plan(&mut edits)?))
            },
            at_projection,
            ..Self::default()
        })
    }

    /// A recovered global proof cannot be led until its destination is attached.
    pub fn awaiting_router() -> Self {
        Self {
            awaiting_router: true,
            at_projection: true,
            ..Default::default()
        }
    }

    /// The two lane cursors published after conversion.
    pub fn add_cursors(growth: &mut Growth) {
        growth.add(CHECKPOINT_KEY_BYTES, Some(CURSOR_VALUE_BYTES), 2);
    }
}

pub type PageCost = Box<dyn Fn(&Decision<'_>, &[u8], bool) -> Result<RecordPages> + Send + Sync>;

// Recount builds a replacement before retiring the current lanes. Keep
// both off the caller's stack and charge each until it is dropped.
type Slots = [Box<[RecordPages]>; 2];
struct Held {
    reserve: PageReserve,
    // A plan only names nodes of the generation it read. Previous generations
    // retain their own credit, as do pending rows in the overlay.
    demand: Option<(u64, Demand)>,
    records: Slots,
    slot_memory: crate::budget::MemoryLease,
    incoming: HashMap<ProjectionOrigin, Weak<Routed>>,
    recovered_through: u64,
}

impl Held {
    fn price(&mut self, store: &crate::Store, slot: &mut RecordPages) -> Result<()> {
        let Some(plan) = slot.plan.take() else {
            return Ok(());
        };
        let (generation, mut plan) = *plan;
        let (_, demand) = match &mut self.demand {
            Some(pair) if pair.0 == generation && pair.1.root() == plan.root() => pair,
            _ => self.demand.insert((
                generation,
                Demand::new(plan.root(), true, store.reserve_memory(0)?),
            )),
        };
        let before = demand.pages();
        demand.apply(&mut plan)?;
        slot.pages += demand.pages() - before;
        Ok(())
    }

    fn prune(&mut self) {
        // A global batch may have failed before publication or been
        // truncated. Its abandoned splits cannot cover another admission.
        let prior = self.incoming.len();
        self.incoming.retain(|_, credit| credit.strong_count() != 0);
        if self.incoming.len() != prior {
            self.demand = None;
        }
    }

    fn undo(&mut self) {
        if let Some((_, demand)) = &mut self.demand {
            demand.undo();
        }
    }

    fn price_batch(&mut self, store: &crate::Store, records: &mut [RecordPages]) -> Result<u64> {
        self.prune();
        self.undo();
        let mut pages = 0;
        for slot in records.iter_mut().filter(|slot| slot.routed.is_none()) {
            self.price(store, slot)?;
            pages += slot.pages;
        }
        Ok(pages)
    }

    fn record(&mut self, lane: usize, sequence: u64) -> &mut RecordPages {
        &mut self.records[lane][(sequence % SLOTS) as usize]
    }
}

#[derive(Default)]
pub(super) struct Ledger(OnceLock<(PageCost, Mutex<Held>)>);

pub(super) struct Claim<'a> {
    journal: &'a ApprovalJournal,
    records: [RecordPages; MAX_BATCH],
    fresh: u64,
}

impl Claim<'_> {
    pub(super) fn keep(mut self, lane: usize, published: &[PublishedRecord]) {
        if let Some((_, held)) = self.journal.pages.0.get() {
            let mut held = held.lock();
            for (record, slot) in published.iter().zip(&mut self.records) {
                // The global proof holds the credit until this local append succeeds.
                if slot.pages != 0
                    && let Some(credit) = slot.routed.take()
                {
                    if let Some(origin) = slot.origin {
                        held.incoming.remove(&origin);
                    }
                    held.reserve.merge(credit.reserve.lock().split(slot.pages));
                }
                *held.record(lane, record.sequence()) = std::mem::take(slot);
            }
            self.fresh = 0;
        }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.fresh != 0
            && let Some((_, held)) = self.journal.pages.0.get()
        {
            let mut held = held.lock();
            held.demand = None;
            held.reserve.release(self.fresh);
        }
    }
}

pub(super) fn decision(mutation: &[u8]) -> Decision<'_> {
    Decision {
        order: 0,
        epoch: 0,
        term: 0,
        origin: None,
        mutation,
    }
}

fn body<'a>(descriptor: &'a [u8], payload: &'a [u8]) -> Result<&'a [u8]> {
    match (descriptor, payload) {
        ([], bytes) | (bytes, []) => Ok(bytes),
        _ => Err(Error::InvalidArgument(
            "expected a single approval payload".into(),
        )),
    }
}

impl ApprovalJournal {
    /// A historical prefix may exceed the current window. Preserve projection,
    /// checkpoint and truncation, but do not take leadership on that prefix.
    pub(super) fn overcommitted(&self) -> bool {
        self.pages.0.get().is_some_and(|(_, held)| {
            let held = held.lock();
            held.reserve.overcommitted()
                || held.records.iter().flatten().any(|slot| {
                    slot.awaiting_router
                        || slot
                            .routed
                            .as_ref()
                            .is_some_and(|credit| credit.reserve.lock().overcommitted())
                })
        })
    }

    pub fn require_leadable(&self) -> Result<()> {
        self.require_writable()?;
        if self.overcommitted() {
            return Err(Error::segment_reserve_exhausted());
        }
        Ok(())
    }

    pub fn claim_pages_with(&self, cost: PageCost) -> Result<()> {
        let held = Held {
            reserve: self.store().reserve_pages(0)?,
            demand: None,
            records: Default::default(),
            slot_memory: self.store().reserve_memory(0)?,
            incoming: HashMap::new(),
            recovered_through: self.order.load(Ordering::Acquire),
        };
        if self.pages.0.set((cost, held.into())).is_err() {
            return Err(Error::Conflict("journal page cost is already set".into()));
        }
        self.recount_pages()
    }

    /// Called on the destination before publishing the wrapped record on shard zero.
    pub fn routed_pages(
        &self,
        decision: &Decision<'_>,
        payload: &[u8],
        recovered: bool,
    ) -> Result<RecordPages> {
        let origin = ProjectionOrigin::from_decision(decision)?
            .ok_or_else(|| Error::corruption("missing routed origin"))?;
        let (cost, held) = self
            .pages
            .0
            .get()
            .ok_or_else(|| Error::corruption("missing destination ledger"))?;
        // Durable but invisible local proofs own their credit on reopen.
        // They cannot enter has_origin: that would skip their projection.
        if recovered
            && (self.has_origin(origin)?
                || held
                    .lock()
                    .records
                    .iter()
                    .flatten()
                    .any(|r| r.origin == Some(origin)))
        {
            return Ok(RecordPages::default());
        }
        if !recovered {
            self.require_writable()?;
        }
        let mut slot = cost(decision, payload, recovered)?;
        if !recovered {
            self.store().reclaim_pages_if_short()?;
        }
        let mut held = held.lock();
        held.prune();
        let credit = if let Some(credit) = held.incoming.get(&origin).and_then(Weak::upgrade) {
            if !recovered {
                return Err(Error::Conflict(
                    "routed approval origin already held".into(),
                ));
            }
            credit
        } else {
            let mut reserve = self.store().reserve_pages(0)?;
            held.undo();
            held.price(self.store(), &mut slot)?;
            let pages = slot.pages;
            if recovered {
                reserve.set_accepted(pages);
            } else if reserve.grow(pages).is_err() {
                held.undo();
                return Err(Self::checkpoint_space_exhausted(
                    Self::PAGES_NEED_CHECKPOINT_SPACE,
                ));
            }
            if let Some((_, demand)) = &mut held.demand {
                demand.keep();
            }
            let credit = Arc::new(Routed {
                reserve: Mutex::new(reserve),
                at_projection: slot.at_projection,
            });
            held.incoming.insert(origin, Arc::downgrade(&credit));
            credit
        };
        Ok(RecordPages {
            at_projection: true,
            routed: Some(credit),
            ..Default::default()
        })
    }

    /// The router is attached after opening the individual stores, before serving.
    pub fn rebuild_routed_pages(&self) -> Result<()> {
        let _gate = self.lock_replication_gate()?;
        self.recount_pages()
    }

    pub(super) fn recount_pages(&self) -> Result<()> {
        let Some((cost, held)) = self.pages.0.get() else {
            return Ok(());
        };
        let projected = self.projected.load(Ordering::Acquire);
        let recovered_through = {
            let mut held = held.lock();
            held.demand = None;
            held.recovered_through
        };
        let memory = self
            .store()
            .reserve_memory(2 * SLOTS as usize * size_of::<RecordPages>())?;
        let mut records: Slots =
            std::array::from_fn(|_| (0..SLOTS).map(|_| RecordPages::default()).collect());
        let mut total = 0u64;
        merge(
            &mut durable_streams(&self.lanes)?,
            usize::MAX,
            |payload, record, decision| {
                let len = record.payload_bytes() as usize;
                let _memory = self.store().reserve_memory(len)?;
                let mut raw = vec![0; len];
                if len != 0 {
                    payload.read(&mut raw)?;
                }
                let mut slot = cost(&decision, &raw, true)?;
                if !slot.at_projection || decision.order > projected {
                    slot.origin = ProjectionOrigin::from_decision(&decision)?;
                    let mut held = held.lock();
                    held.price(self.store(), &mut slot)?;
                    if let Some((_, demand)) = &mut held.demand {
                        demand.keep();
                    }
                    slot.recovered = decision.order <= recovered_through;
                    total += slot.pages;
                    records[payload.lane()][(record.sequence() % SLOTS) as usize] = slot;
                }
                Ok(true)
            },
        )?;
        let mut held = held.lock();
        held.records = records;
        held.slot_memory = memory;
        held.recovered_through = held
            .recovered_through
            .min(self.order.load(Ordering::Acquire));
        held.reserve.set_accepted(total);
        Ok(())
    }

    pub(super) fn claim_pages<'r>(
        &self,
        records: impl Iterator<Item = Result<(Decision<'r>, &'r [u8], &'r [u8])>>,
    ) -> Result<Claim<'_>> {
        self.require_writable()?;
        let mut claim = Claim {
            journal: self,
            records: std::array::from_fn(|_| Default::default()),
            fresh: 0,
        };
        let Some((cost, held)) = self.pages.0.get() else {
            return Ok(claim);
        };
        for (index, record) in records.enumerate() {
            let (previous, rest) = claim.records.split_at_mut(index);
            let slot = &mut rest[0];
            let (decision, descriptor, payload) = record?;
            let origin = ProjectionOrigin::from_decision(&decision)?;
            if let Some(origin) = origin
                && let Some(credit) = held.lock().incoming.get(&origin).and_then(Weak::upgrade)
                && credit.reserve.lock().pages() != 0
            {
                if previous.iter().any(|prior| {
                    prior
                        .routed
                        .as_ref()
                        .is_some_and(|other| Arc::ptr_eq(other, &credit))
                }) {
                    return Err(Error::Conflict("duplicate routed approval origin".into()));
                }
                // The owning shard already admitted the identical routed
                // decision before global append. Never walk or price it again.
                slot.at_projection = credit.at_projection;
                slot.pages = credit.reserve.lock().pages();
                slot.routed = Some(credit);
            } else {
                *slot = cost(&decision, body(descriptor, payload)?, false)?;
            }
            slot.origin = origin;
        }
        self.store().reclaim_pages_if_short()?;
        let mut held = held.lock();
        let total = held.price_batch(self.store(), &mut claim.records)?;
        if held.reserve.grow(total).is_err() {
            held.undo();
            return Err(Self::checkpoint_space_exhausted(
                Self::PAGES_NEED_CHECKPOINT_SPACE,
            ));
        }
        if let Some((_, demand)) = &mut held.demand {
            demand.keep();
        }
        claim.fresh = total;
        Ok(claim)
    }

    pub(super) fn has_page_room<'r>(
        &self,
        records: impl Iterator<Item = (&'r [u8], &'r [u8], &'r [u8])>,
    ) -> Result<bool> {
        let Some((cost, held)) = self.pages.0.get() else {
            return Ok(true);
        };
        let mut batch = records
            .map(|(mutation, descriptor, payload)| {
                cost(&decision(mutation), body(descriptor, payload)?, false)
            })
            .collect::<Result<Vec<_>>>()?;
        self.store().reclaim_pages_if_short()?;
        let mut held = held.lock();
        let pages = held.price_batch(self.store(), &mut batch)?;
        held.undo();
        Ok(held.reserve.fits(pages))
    }

    pub(super) fn project_with_pages(
        &self,
        lane: usize,
        record: &crate::journal::Record,
        apply: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let Some((_, held)) = self.pages.0.get() else {
            return apply();
        };
        let mut slot = {
            let mut held = held.lock();
            let slot = held.record(lane, record.sequence());
            if !slot.at_projection {
                drop(held);
                return apply();
            }
            // Projected rows are still pending in the active overlay. The
            // count stays valid until a different generation is read.
            std::mem::take(slot)
        };
        let reserve = held.lock().reserve.split(slot.pages);
        reserve.project(slot.recovered, apply, |rest| {
            let mut held = held.lock();
            slot.pages = rest.pages();
            *held.record(lane, record.sequence()) = std::mem::take(&mut slot);
            held.reserve.merge(rest);
        })
    }

    pub(super) fn release_pages(&self, lane: usize, first: u64, last: u64) {
        if let Some((_, held)) = self.pages.0.get() {
            let mut held = held.lock();
            let pages = (first..=last)
                .map(|sequence| std::mem::take(held.record(lane, sequence)).pages)
                .sum();
            held.reserve.release(pages);
        }
    }
}
