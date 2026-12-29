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
    sync::{Arc, Weak, atomic::Ordering},
};

// Ordinary work leaves one maximum batch for settlement. Only barriers can use the rest.
const APPEND_STOP: u64 = super::merge::WINDOW - MAX_BATCH as u64;
const _: () = assert!(APPEND_STOP < super::merge::WINDOW);

struct Routed {
    origin: ProjectionOrigin,
    reserve: Mutex<PageReserve>,
    at_projection: bool,
}
type Credit = Arc<Routed>;

#[derive(Default)]
pub struct RecordPages {
    proof_memory: Option<crate::budget::MemoryLease>,
    pages: u64,
    overlay: Option<Box<PageReserve>>,
    estimate: Option<(usize, usize)>,
    plan: Option<Box<(u64, Plan)>>,
    origin: Option<ProjectionOrigin>,
    at_projection: bool,
    routed: Option<Credit>,
    awaiting_router: bool,
}

impl RecordPages {
    // Both copies of the mutation can remain indexed after projection.
    // Keep the lease through release_pages, without charging unused slots.
    fn reserve_proof(&mut self, store: &crate::Store) -> Result<()> {
        self.proof_memory = Some(store.reserve_memory(
            size_of::<Option<ProjectionOrigin>>() + 2 * crate::journal::MAX_MUTATION_BYTES,
        )?);
        Ok(())
    }

    pub fn local(
        store: &crate::Store,
        decision: &Decision<'_>,
        mut growth: Growth,
        at_projection: bool,
        mut edits: Vec<(&[u8], Option<usize>)>,
    ) -> Result<Self> {
        let origin = ProjectionOrigin::layout(decision.mutation.len());
        growth.add(origin.0, origin.1, 1);
        let estimate = if at_projection {
            let mut body = 0usize;
            let mut staging = 0usize;
            for (len, value) in
                std::iter::once(origin).chain(edits.iter().map(|(k, v)| (k.len(), *v)))
            {
                body = crate::transaction::wal_entry_bytes(len, value)
                    .and_then(|bytes| body.checked_add(bytes))
                    .ok_or_else(crate::budget::exhausted)?;
                staging = staging
                    .checked_add(crate::transaction::staging_entry_bytes(len, value)?)
                    .ok_or_else(crate::budget::exhausted)?;
            }
            Some((body, staging))
        } else {
            None
        };
        // Price each alternative on a repeated key before coalescing distinct keys.
        edits.sort_unstable_by_key(|e| e.0);
        edits.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            growth.add(later.0.len(), later.1, 1);
            true
        });
        let plan = match edits.as_slice() {
            [] => None,
            [(key, value)] => {
                growth.add(key.len(), *value, 1);
                None
            }
            _ => Some(Box::new(store.approval_plan(&mut edits)?)),
        };
        Ok(Self {
            estimate,
            at_projection,
            pages: store.growth_pages(&growth)?,
            plan,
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

    /// The lane positions included in a checkpoint.
    pub fn add_cursors(growth: &mut Growth) {
        growth.add(CHECKPOINT_KEY_BYTES, Some(CURSOR_VALUE_BYTES), 2);
    }
}

pub type PageCost =
    Box<dyn Fn(&crate::Store, &Decision<'_>, &[u8], bool) -> Result<RecordPages> + Send + Sync>;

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
    uncertain: Vec<RecordPages>,
    incoming: HashMap<[u8; 32], Weak<Routed>>,
}

impl Held {
    fn price(&mut self, store: &crate::Store, slot: &mut RecordPages) -> Result<()> {
        if let Some((body, added)) = slot.estimate.take()
            && slot.overlay.is_none()
        {
            slot.overlay = Some(Box::new(store.reserve_projection(body, added)?));
        }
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

pub(super) struct Ledger(PageCost, Mutex<Held>);
impl Ledger {
    pub(super) fn new(store: &crate::Store, cost: PageCost) -> Result<Self> {
        Ok(Self(
            Box::new(move |store, decision, payload, recovered| {
                if let Some(raw) = decision.configuration()? {
                    use contracts::replication::Configuration;
                    if !payload.is_empty() || Configuration::decode(raw)?.order != decision.order {
                        return Err(Error::corruption("invalid configuration entry"));
                    }
                    return RecordPages::local(
                        store,
                        decision,
                        Growth::default(),
                        true,
                        vec![(Configuration::KEY, Some(raw.len()))],
                    );
                }
                cost(store, decision, payload, recovered)
            }),
            Mutex::new(Held {
                reserve: store.reserve_pages(0)?,
                demand: None,
                records: Default::default(),
                slot_memory: store.reserve_memory(0)?,
                uncertain: Vec::new(),
                incoming: HashMap::new(),
            }),
        ))
    }
}

pub(super) struct Claim<'a> {
    journal: &'a ApprovalJournal,
    records: [RecordPages; MAX_BATCH],
    fresh: u64,
}

impl Claim<'_> {
    // A leader projects its own destination before the global callback.
    // Its transferred credit binds the decision to the certified route.
    pub(super) fn destination(&self, index: usize) -> bool {
        self.records[index].pages != 0 && self.records[index].routed.is_some()
    }

    pub(super) fn keep(mut self, lane: usize, published: &[PublishedRecord]) {
        {
            let mut held = self.journal.pages.1.lock();
            for (record, slot) in published.iter().zip(&mut self.records) {
                // The global proof holds the credit until this local append succeeds.
                if slot.pages != 0
                    && let Some(credit) = slot.routed.take()
                {
                    held.incoming.remove(&credit.origin.identity);
                    let mut reserve = credit.reserve.lock();
                    let mut pages = reserve.split(slot.pages);
                    let mut overlay = pages.split(0);
                    overlay.take_projection(&mut reserve);
                    slot.overlay = Some(Box::new(overlay));
                    held.reserve.merge(pages);
                }
                *held.record(lane, record.sequence()) = std::mem::take(slot);
            }
            self.fresh = 0;
        }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.fresh != 0 {
            let mut held = self.journal.pages.1.lock();
            held.demand = None;
            if self.journal.healthy().is_err() {
                held.uncertain.extend(std::mem::take(&mut self.records));
            } else {
                held.reserve.release(self.fresh);
            }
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

impl Routed {
    fn matches(&self, next: &ProjectionOrigin) -> Result<()> {
        if self.origin.identity != next.identity || self.origin.value()[32] != next.value()[32] {
            return Err(Error::conflict("routed decision"));
        }
        self.origin.covered(next.value())?;
        Ok(())
    }
}
impl ApprovalJournal {
    /// Leadership requires the complete routed ledger.
    pub(super) fn overcommitted(&self) -> bool {
        {
            let held = self.pages.1.lock();
            held.reserve.overcommitted()
                || held.records.iter().flatten().any(|slot| {
                    slot.awaiting_router
                        || slot
                            .routed
                            .as_ref()
                            .is_some_and(|credit| credit.reserve.lock().overcommitted())
                })
        }
    }

    pub fn require_leadable(&self) -> Result<()> {
        self.healthy()?;
        self.require_writable()?;
        if self.overcommitted() {
            return Err(Error::segment_reserve_exhausted());
        }
        Ok(())
    }

    /// Match a source frame after this destination has checkpointed its effects.
    pub fn routed_through(&self, decision: &Decision<'_>, payload: &[u8]) -> Result<bool> {
        self.healthy()?;
        decision.verify_record(*blake3::hash(payload).as_bytes())?;
        let binding = decision.route_binding()?;
        let raw = self
            .store()
            .get(&super::merge::checkpoint_key(&self.lanes))?;
        Ok(super::merge::Frontier::read(raw.as_deref())?
            .routes
            .contains(&binding))
    }

    /// Called on the destination before publishing the wrapped record on shard zero.
    pub fn routed_pages(
        &self,
        decision: &Decision<'_>,
        payload: &[u8],
        recovered: bool,
    ) -> Result<RecordPages> {
        if recovered && self.routed_through(decision, payload)? {
            return Ok(RecordPages::default());
        }
        // The global order locates the route. The destination assigns its own order.
        let origin = ProjectionOrigin::from_decision(&Decision {
            order: 0,
            ..*decision
        })?
        .ok_or_else(|| Error::corruption("missing routed origin"))?;
        let Ledger(cost, held) = &self.pages;
        if recovered {
            if self.has_origin(origin.clone())? {
                return Ok(RecordPages::default());
            }
            if let Some(mark) = held
                .lock()
                .records
                .iter()
                .flatten()
                .filter_map(|r| r.origin.as_ref())
                .find(|m| m.identity == origin.identity)
            {
                origin.covered(mark.value())?;
                return Ok(RecordPages::default());
            }
        }
        let mut slot = cost(self.store(), decision, payload, recovered)?;
        if !recovered {
            self.healthy()?;
            self.require_writable()?;
            self.store().reclaim_pages_if_short()?;
        }
        let mut held = held.lock();
        held.prune();
        let credit =
            if let Some(credit) = held.incoming.get(&origin.identity).and_then(Weak::upgrade) {
                credit.matches(&origin)?;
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
                if let Some(mut overlay) = slot.overlay.take() {
                    reserve.take_projection(&mut overlay);
                }
                if reserve.grow(pages).is_err() {
                    held.undo();
                    return Err(Self::checkpoint_space_exhausted(
                        Self::PAGES_NEED_CHECKPOINT_SPACE,
                    ));
                }
                if let Some((_, demand)) = &mut held.demand {
                    demand.keep();
                }
                let credit = Arc::new(Routed {
                    origin,
                    reserve: Mutex::new(reserve),
                    at_projection: slot.at_projection,
                });
                held.incoming
                    .insert(credit.origin.identity, Arc::downgrade(&credit));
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
        let Ledger(cost, held) = &self.pages;
        let projected = self.projected.load(Ordering::Acquire);
        held.lock().demand = None;
        let memory = self.store().reserve_memory(
            crate::journal::approval::WINDOW
                * (size_of::<RecordPages>() + size_of::<Option<ProjectionOrigin>>()),
        )?;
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
                let mut slot = cost(self.store(), &decision, &raw, true)?;
                slot.reserve_proof(self.store())?;
                if !slot.at_projection || decision.order > projected {
                    slot.origin = ProjectionOrigin::from_decision(&decision)?;
                    if slot.at_projection
                        && let Some(mark) = &slot.origin
                        && mark.persisted(self.store())?
                    {
                        records[payload.lane()][(record.sequence() % SLOTS) as usize] =
                            RecordPages {
                                origin: slot.origin,
                                proof_memory: slot.proof_memory,
                                ..Default::default()
                            };
                        return Ok(true);
                    }
                    let mut held = held.lock();
                    if !held.records[payload.lane()].is_empty() {
                        let old = held.record(payload.lane(), record.sequence());
                        if old.origin == slot.origin && slot.estimate.is_some() {
                            slot.overlay = old.overlay.take();
                        }
                    }
                    held.price(self.store(), &mut slot)?;
                    if let Some((_, demand)) = &mut held.demand {
                        demand.keep();
                    }
                    total += slot.pages;
                } else {
                    // Projection already consumed this reservation. Keep only
                    // the proof lease until its checkpoint.
                    slot = RecordPages {
                        proof_memory: slot.proof_memory,
                        ..Default::default()
                    };
                }
                records[payload.lane()][(record.sequence() % SLOTS) as usize] = slot;
                Ok(true)
            },
        )?;
        let mut held = held.lock();
        held.records = records;
        held.slot_memory = memory;
        let previous = held.reserve.pages();
        held.reserve.grow(total.saturating_sub(previous))?;
        held.reserve.release(previous.saturating_sub(total));
        Ok(())
    }

    pub(super) fn claim_pages<'r>(
        &self,
        records: impl Iterator<Item = Result<(Decision<'r>, &'r [u8], &'r [u8])>>,
    ) -> Result<Claim<'_>> {
        self.healthy()?;
        self.require_writable()?;
        let mut claim = Claim {
            journal: self,
            records: std::array::from_fn(|_| Default::default()),
            fresh: 0,
        };

        for (index, record) in records.enumerate() {
            let (previous, rest) = claim.records.split_at_mut(index);
            let slot = &mut rest[0];
            let (decision, descriptor, payload) = record?;
            let raw = body(descriptor, payload)?;
            let origin = ProjectionOrigin::from_decision(&decision)?
                .ok_or_else(|| Error::corruption("missing approval origin"))?;
            let stop = if decision.is_barrier() {
                super::merge::WINDOW
            } else {
                APPEND_STOP
            };
            if decision
                .order
                .saturating_sub(self.retired.load(Ordering::Acquire))
                > stop
            {
                return Err(Self::checkpoint_space_exhausted(Self::SETTLEMENT_WINDOW));
            }
            decision.verify_record(*blake3::hash(raw).as_bytes())?;
            let Ledger(cost, held) = &self.pages;
            let overlaps = |mark: &ProjectionOrigin| mark.identity == origin.identity;
            if previous
                .iter()
                .filter_map(|slot| slot.origin.as_ref())
                .any(overlaps)
                || self.origins.lock().iter().flatten().flatten().any(overlaps)
                || origin.persisted(self.store())?
            {
                return Err(Error::conflict("decision already published"));
            }
            let incoming = {
                let held = held.lock();
                if held
                    .records
                    .iter()
                    .flatten()
                    .filter_map(|r| r.origin.as_ref())
                    .any(overlaps)
                {
                    return Err(Error::conflict("decision already published"));
                }
                held.incoming.get(&origin.identity).and_then(Weak::upgrade)
            };
            if let Some(credit) = incoming
                && credit.reserve.lock().pages() != 0
            {
                credit.matches(&origin)?;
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
                *slot = cost(self.store(), &decision, raw, false)?;
            }
            slot.reserve_proof(self.store())?;
            slot.origin = Some(origin);
        }
        let Ledger(_, held) = &self.pages;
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
        records: impl Iterator<Item = (&'r [u8], &'r [u8], &'r [u8])> + Clone,
    ) -> Result<bool> {
        let Ledger(cost, held) = &self.pages;
        let mut batch = records
            .map(|(mutation, descriptor, payload)| {
                cost(
                    self.store(),
                    &decision(mutation),
                    body(descriptor, payload)?,
                    false,
                )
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
        let Ledger(_, held) = &self.pages;
        let mut slot = {
            let mut held = held.lock();
            let slot = held.record(lane, record.sequence());
            if !slot.at_projection {
                let origin = slot.origin.clone();
                drop(held);
                // A durable receipt may still need its local pin replayed.
                apply()?;
                self.index_origin(lane, record.sequence(), origin);
                return Ok(());
            }
            std::mem::take(slot)
        };
        let mut reserve = held.lock().reserve.split(slot.pages);
        if let Some(overlay) = &mut slot.overlay {
            reserve.take_projection(overlay);
        }
        reserve.project(slot.origin.clone(), apply, |mut rest| {
            if let Some(overlay) = &mut slot.overlay {
                overlay.take_projection(&mut rest);
            }
            let mut held = held.lock();
            slot.pages = rest.pages();
            *held.record(lane, record.sequence()) = std::mem::take(&mut slot);
            held.reserve.merge(rest);
        })?;
        {
            let mut held = held.lock();
            let record = held.record(lane, record.sequence());
            record.proof_memory = slot.proof_memory;
        }
        self.index_origin(lane, record.sequence(), slot.origin);
        Ok(())
    }

    pub(super) fn release_pages(&self, lane: usize, first: u64, last: u64) {
        {
            let mut held = self.pages.1.lock();
            let pages = (first..=last)
                .map(|sequence| std::mem::take(held.record(lane, sequence)).pages)
                .sum();
            held.reserve.release(pages);
        }
    }
}
