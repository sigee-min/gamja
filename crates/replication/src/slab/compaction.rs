//! Dedicated-packer batch slab compaction reclaiming fragmented `.slab` space without
//! polluting `S3-FIFO` or clobbering the foreground `StripePacker` (`SF-12`).
#![forbid(unsafe_code)]

use super::{
    format::SlabBinding,
    format::SlabDescribePayload,
    forward::Lanes,
    member::covers,
    packer::{StagedChunk, StripePacker},
    sizing::{ABSENT, CONTRADICTION, Gathered, LONGER, SILENT, Weighing, union_bytes},
    store::SlabFabric,
    transport::LocalSlabShard,
    writer::StripeRecord,
};
use contracts::{
    replication::{Configuration, ReplicaId},
    slab::{
        CompactReport, ExtentPtr, SlabRef,
        forward::{CLOSED_KEY, Write, closed_with, retired_version},
    },
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, atomic::Ordering},
};

/// Pages of other members' slabs one pass reads.
const LIST_PAGES: usize = 64;

/// Requests one collection page sends to holders of other stores' slabs.
const PAGE_LOOKUPS: usize = 512;

/// Slabs sealed in one decision, ahead of being weighed.
const SEAL_PAGE: usize = 256;

/// How far the slab lists of the other members' disks are read.
#[derive(Default)]
pub(super) struct Listing {
    /// Which start this is; a page read for an earlier one is dropped.
    start: u64,
    disks: BTreeSet<ReplicaId>,
    /// The last entry entered from each disk not read to its end.
    after: BTreeMap<ReplicaId, SlabRef>,
    done: BTreeSet<ReplicaId>,
    /// The disks whose lists named each slab; kept when the lists start over.
    holders: BTreeMap<SlabRef, BTreeSet<ReplicaId>>,
    /// Slabs still to be weighed, each with what is gathered of it.
    unweighed: VecDeque<Weighing>,
    /// Why each slab weighed without a size has none.
    unsized_slabs: BTreeMap<SlabRef, &'static str>,
    /// The counts of `unsized_slabs` last warned about.
    warned: BTreeMap<&'static str, u64>,
}

impl Listing {
    fn counts(&self) -> BTreeMap<&'static str, u64> {
        let mut counts = BTreeMap::new();
        for reason in self.unsized_slabs.values() {
            *counts.entry(*reason).or_default() += 1;
        }
        counts
    }

    /// Warn once for each change of how many slabs have no size, by reason.
    fn warn_unsized(&mut self) {
        let counts = self.counts();
        if counts == self.warned {
            return;
        }
        let of = |reason| counts.get(reason).copied().unwrap_or(0);
        model::log::warn(
            "replication",
            "slabs of unknown size count as whole ones",
            &[SILENT, ABSENT, LONGER, CONTRADICTION]
                .map(|reason| model::log::Field::u64(reason, of(reason))),
        );
        self.warned = counts;
    }
}

struct ClearCompactionPacker<'a>(&'a SlabFabric);

impl Drop for ClearCompactionPacker<'_> {
    fn drop(&mut self) {
        *self.0.compaction_packer.lock() = None;
    }
}

/// A pass that moved its slab leaves nothing to reopen; any other way out does.
struct ReopenDrained<'a>(&'a SlabFabric, SlabRef);

impl Drop for ReopenDrained<'_> {
    fn drop(&mut self) {
        self.0.cas.abort_drain_slab(self.1);
    }
}

/// Where the last of `records` ends in fragment `index`.
fn written_end(records: &[Arc<StripeRecord>], index: u8) -> Option<u64> {
    let ends = records.iter().filter_map(|stripe| {
        let offset = stripe.shard_disk_offsets.get(usize::from(index));
        offset
            .copied()
            .flatten()?
            .checked_add(u64::from(stripe.header.shard_bytes))
    });
    ends.max()
}

impl SlabFabric {
    /// Of a slab another store wrote, a member logs no stripe: it holds a
    /// fragment, counts references, or finds it only on another holder. These are
    /// queued here and weighed over the following pages. The queue is filled
    /// again only once it is empty, so one that fails waits for all others.
    fn queue_held_slabs(&self, membership: Option<&[u8]>) -> Result<()> {
        // A holder is reached at the disks the ordered membership lists.
        if let Some(held) = membership {
            self.name_disks(&Configuration::decode(held)?.disks);
        }
        if self.wal.is_none() {
            return Ok(());
        }
        let _pass = self.passes.lock();
        self.read_lists();
        if !self.listing.lock().unweighed.is_empty() {
            return Ok(());
        }
        let mut held = BTreeMap::<SlabRef, Vec<LocalSlabShard>>::new();
        for shard in self.transport.list_local_shards()? {
            held.entry(shard.slab_id).or_default().push(shard);
        }
        for slab in self.cas.counted_slabs() {
            held.entry(slab).or_default();
        }
        held.retain(|&slab, shards| {
            !slab.is_zero() && slab.store != self.origin.0 && self.unweighed(slab, shards)
        });
        // Counted as unknown from now on, not as nothing, until it is weighed.
        for (&slab, shards) in &held {
            if !shards.is_empty() {
                self.cas.list_slab(slab);
            }
        }
        let queued = held
            .into_iter()
            .map(|(slab, shards)| Weighing::new(slab, shards));
        self.listing.lock().unweighed = queued.collect();
        Ok(())
    }

    /// Whether the stripes `records` name reach everything held here.
    fn reaches(shards: &[LocalSlabShard], records: &[Arc<StripeRecord>]) -> bool {
        !records.is_empty()
            && shards
                .iter()
                .all(|shard| written_end(records, shard.shard_index) >= Some(shard.size_bytes))
    }

    /// Whether a holder has to be asked about this slab.
    fn unweighed(&self, id: SlabRef, shards: &[LocalSlabShard]) -> bool {
        let confirmed = !shards.is_empty() || !self.cas.slab_pointers(id).is_empty();
        let sized = self.cas.slab_usage(id).is_some();
        !(self.cas.forwards.read().retired(id)
            || self.pending_deletes.lock().contains_key(&id)
            || (sized && (!confirmed || Self::reaches(shards, &self.directory.slab_stripes(id)))))
    }

    /// Weigh queued slabs, sending at most `PAGE_LOOKUPS` requests; a slab
    /// that needs more goes on in the next page. The writer made the fragments
    /// durable before any pointer into them was decided, so the records, and
    /// with them the slab's size and binding, are read from there. A slab a
    /// fragment or a reference here confirms is logged as the writer logged it;
    /// one only a peer lists keeps its size in memory. Evidence that is short of
    /// a holder, of what a disk here holds or of a reference leaves the slab
    /// for a later turn.
    fn weigh_held_slabs(&self) -> Result<()> {
        if self.wal.is_none() {
            return Ok(());
        }
        let _pass = self.passes.lock();
        let mut budget = PAGE_LOOKUPS;
        let mut busy = BTreeSet::new();
        let mut turns = self.listing.lock().unweighed.len();
        while turns > 0 {
            turns -= 1;
            let Some(mut weighing) = self.listing.lock().unweighed.pop_front() else {
                break;
            };
            let id = weighing.slab;
            if !self.unweighed(id, &weighing.shards) {
                continue;
            }
            self.seal_ahead(id);
            let listed = self.listing.lock().holders.get(&id).cloned();
            weighing.listed_by(listed.unwrap_or_default());
            match self.gather(&mut weighing, &mut budget, &mut busy)? {
                Gathered::Spent => {
                    self.listing.lock().unweighed.push_front(weighing);
                    break;
                }
                // To the back: the slabs behind it may need no busy node.
                Gathered::Busy => self.listing.lock().unweighed.push_back(weighing),
                Gathered::Unknown(reason) => self.leave_unsized(id, reason),
                Gathered::All(replies) => self.weigh(id, &weighing.shards, replies)?,
            }
        }
        self.listing.lock().warn_unsized();
        Ok(())
    }

    /// Seal `slab` and the ones queued behind it, in one decision. A refused
    /// one leaves them unsealed, and so unsized.
    fn seal_ahead(&self, slab: SlabRef) {
        if self.cas.forwards.read().sealed(slab) {
            return;
        }
        let behind: Vec<_> = {
            let listing = self.listing.lock();
            let queued = listing.unweighed.iter().map(|queued| queued.slab);
            queued.take(SEAL_PAGE - 1).collect()
        };
        let slabs: Vec<_> = std::iter::once(slab).chain(behind).collect();
        let _ = self.seal(&slabs);
    }

    fn leave_unsized(&self, slab: SlabRef, reason: &'static str) {
        self.cas.size_listed(slab, 0);
        self.listing.lock().unsized_slabs.insert(slab, reason);
    }

    fn weigh(
        &self,
        id: SlabRef,
        shards: &[LocalSlabShard],
        replies: Vec<(ReplicaId, SlabDescribePayload)>,
    ) -> Result<()> {
        let Some(wal) = &self.wal else {
            return Ok(());
        };
        let referred = self.cas.slab_pointers(id);
        let confirmed = !shards.is_empty() || !referred.is_empty();
        let stored = union_bytes(&replies);
        let assembled = self.reader.assemble(id, replies);
        let (Some(stored), Ok(assembled)) = (stored, assembled) else {
            self.leave_unsized(id, CONTRADICTION);
            return Ok(());
        };
        let Some((_, records)) = assembled else {
            if confirmed {
                self.leave_unsized(id, SILENT);
            } else {
                self.cas.drop_listed(id);
                self.listing.lock().unsized_slabs.remove(&id);
            }
            return Ok(());
        };
        let records: Vec<_> = records.into_iter().map(Arc::new).collect();
        // A holder that showed no stripe of its fragment did not answer for it.
        let answered = records.first().is_some_and(|first| {
            (0..first.shard_disk_offsets.len()).all(|index| {
                records
                    .iter()
                    .any(|record| record.shard_disk_offsets[index].is_some())
            })
        });
        let covered = referred
            .iter()
            .all(|&ptr| records.iter().any(|record| covers(&record.header, ptr)));
        if !(answered && covered && Self::reaches(shards, &records)) {
            self.leave_unsized(id, SILENT);
            return Ok(());
        }
        if !confirmed {
            self.cas.size_listed(id, stored);
            self.listing.lock().unsized_slabs.remove(&id);
            return Ok(());
        }
        // Only the chosen copy is recorded: another copy with more leaves the
        // size unknown.
        let sizes = records.iter().map(|r| u64::from(r.header.payload_bytes));
        if sizes.sum::<u64>() != stored {
            self.leave_unsized(id, LONGER);
            return Ok(());
        }
        for page in records.chunks(256) {
            self.checkpoint_wal_if_needed()?;
            wal.apply_stripes(&self.directory, &self.cas, page)?;
        }
        self.listing.lock().unsized_slabs.remove(&id);
        Ok(())
    }

    fn remote_disks(&self) -> BTreeSet<ReplicaId> {
        let targets = self.targets_snapshot();
        let disks = targets.iter().map(|target| target.replica);
        disks
            .filter(|disk| !self.transport.is_local_disk(*disk))
            .collect()
    }

    /// Start the lists over: nothing read so far proves that no slab is missing.
    pub fn forget_listing(&self) {
        let disks = self.remote_disks();
        let mut listing = self.listing.lock();
        self.cas
            .unproven
            .store(!disks.is_empty(), Ordering::Release);
        *listing = Listing {
            start: listing.start + 1,
            disks,
            holders: std::mem::take(&mut listing.holders),
            unsized_slabs: std::mem::take(&mut listing.unsized_slabs),
            warned: std::mem::take(&mut listing.warned),
            ..Default::default()
        };
    }

    /// Read the lists of the `back` disks from the start, and drop what they
    /// said before; every other disk keeps its place. The proof ends until all
    /// are read.
    pub(super) fn relist(&self, back: &BTreeSet<ReplicaId>) {
        let disks = self.remote_disks();
        let mut listing = self.listing.lock();
        self.cas
            .unproven
            .store(!disks.is_empty(), Ordering::Release);
        listing.start += 1;
        for disk in back {
            listing.after.remove(disk);
            listing.done.remove(disk);
            for weighing in &mut listing.unweighed {
                weighing.forget(*disk);
            }
        }
    }

    /// Enter the slabs the other members' disks hold, a bounded number of pages
    /// from where the last pass stopped. A disk's place moves only past entries
    /// entered, and a disk that does not answer keeps it. A list says nothing
    /// about a slab it leaves out. No lock is held while a disk answers.
    fn read_lists(&self) {
        let disks = self.remote_disks();
        let start = {
            let mut listing = self.listing.lock();
            let forwards = self.cas.forwards.read();
            listing.holders.retain(|&slab, _| !forwards.retired(slab));
            drop(forwards);
            if listing.disks != disks {
                self.cas
                    .unproven
                    .store(!disks.is_empty(), Ordering::Release);
                listing.disks.clone_from(&disks);
            }
            listing.start
        };
        let mut silent = BTreeSet::new();
        let mut pages = LIST_PAGES;
        for &disk in &disks {
            while pages > 0 {
                let after = {
                    let listing = self.listing.lock();
                    if listing.start != start || listing.done.contains(&disk) {
                        break;
                    }
                    listing.after.get(&disk).copied().unwrap_or(SlabRef::ZERO)
                };
                let page = self.transport.list_slabs(disk, after);
                let mut listing = self.listing.lock();
                if listing.start != start {
                    return;
                }
                let Ok(page) = page else {
                    self.cas.unproven.store(true, Ordering::Release);
                    silent.insert(disk);
                    break;
                };
                // Each page goes on above the last one, whatever it repeats.
                let Some(last) = page.iter().copied().max().filter(|last| *last > after) else {
                    listing.done.insert(disk);
                    listing.after.remove(&disk);
                    break;
                };
                for slab in page {
                    if !slab.is_zero()
                        && slab.store != self.origin.0
                        && !self.cas.forwards.read().retired(slab)
                        && !self.pending_deletes.lock().contains_key(&slab)
                    {
                        self.cas.list_slab(slab);
                        // Sized without this holder: unknown until it answers.
                        if listing.holders.entry(slab).or_default().insert(disk) {
                            self.cas.size_listed(slab, 0);
                        }
                    }
                }
                listing.after.insert(disk, last);
                pages -= 1;
            }
        }
        let mut listing = self.listing.lock();
        if listing.start != start {
            return;
        }
        if disks.iter().all(|disk| listing.done.contains(disk)) {
            self.cas.unproven.store(false, Ordering::Release);
            listing.done.clear();
        } else if disks
            .iter()
            .all(|disk| listing.done.contains(disk) || silent.contains(disk))
        {
            // The disks that answer are read again while the others stay silent.
            listing.done.clear();
        }
    }

    /// A crash can leave an append beyond the last published stripe on a
    /// destination that already holds live data. Only nominate it. The same
    /// lane decision and pin checks govern the whole slab as for any move.
    /// Without a restart, abandoning the append nominates it instead.
    pub(super) fn nominate_unpublished_tails(&self) -> Result<()> {
        for shard in self.transport.list_local_shards()? {
            let id = shard.slab_id;
            if id.store != self.origin.0 {
                continue;
            }
            let end = written_end(&self.directory.slab_stripes(id), shard.shard_index);
            if end.is_some_and(|end| end < shard.size_bytes) {
                self.cas.nominate_tail(id);
            }
        }
        Ok(())
    }

    /// How many slabs are left without a size, by reason.
    pub fn unsized_slabs(&self) -> BTreeMap<&'static str, u64> {
        self.listing.lock().counts()
    }

    pub(super) fn forget_unsized(&self, slab: SlabRef) {
        self.listing.lock().unsized_slabs.remove(&slab);
    }

    /// Slabs weighed without a size that only their size keeps: they are
    /// retired like any other nothing names. Lines that contradict each other
    /// are kept as evidence.
    fn retirable_unsized(&self) -> BTreeSet<SlabRef> {
        let listing = self.listing.lock();
        let found = listing.unsized_slabs.iter();
        found
            .filter(|&(_, &reason)| reason != CONTRADICTION)
            .map(|(&slab, _)| slab)
            .collect()
    }

    pub fn compact_page(
        &self,
        cursor: &mut (usize, Option<SlabRef>),
        limit: usize,
        held: &mut BTreeMap<&'static str, u64>,
    ) -> Result<(CompactReport, u64)> {
        // Replay any physical shard deletes queued before a previous crash even when no new
        // slabs qualify for compaction.
        self.drain_pending_shard_deletes()?;
        if *cursor == Default::default() {
            // What the releases before this pass let go of here may be retired already.
            self.retire_listed()?;
            // The member that decides moves weighs every slab it holds.
            match self.move_plan()? {
                Some(lanes) => self.queue_held_slabs(lanes[0].1.configuration.as_deref())?,
                None => self.forget_listing(),
            }
        }
        self.weigh_held_slabs()?;

        let active_slab = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            if let Some((total, live)) = self.cas.slab_usage(active)
                && total > 0
                && live.saturating_mul(100) / total < 50
            {
                let mut slab_pins = self.cas.slab_write_pins();
                if let Some(packed) = self.take_packer_flush(&mut packer, &mut slab_pins)? {
                    drop(packer);
                    self.commit_packed_stripe(packed, self.cas.epoch(), None, slab_pins)?;
                    let mut packer = self.packer.lock();
                    packer.rotate_slab();
                } else {
                    packer.rotate_slab();
                }
                None
            } else {
                Some(active)
            }
        };

        let idle = self.retirable_unsized();
        let (scanned_slabs, eligible_slabs, partial) =
            self.cas
                .compaction_page((active_slab, &idle), cursor, limit, held);
        let mut report = CompactReport {
            scanned_slabs,
            eligible_slabs,
            compacted_slabs: 0,
            reclaimed_bytes: 0,
            relocated_extents: 0,
        };

        // Dedicated compaction packer isolated from foreground `self.packer` yet tracked by
        // `self.compaction_packer` so degradation, topology changes, and abandoned-slab
        // reclamation can seal it before relinquishing slab ownership.
        let _clear_comp_packer = ClearCompactionPacker(self);
        // Slabs of one binding fill the same destination.
        report.eligible_slabs.sort_by_cached_key(|&slab| {
            let binding = self.directory.binding(slab);
            binding.map(|binding| match &*binding {
                SlabBinding::General => (String::new(), 0),
                SlabBinding::Profile(p) => (p.profile_id.clone(), p.revision),
            })
        });
        for idx in 0..report.eligible_slabs.len() {
            let old_slab_id = report.eligible_slabs[idx];
            if let Some(reason) = self.compact_single_slab(old_slab_id, &mut report)?
                && let Some((total, live)) = self.cas.slab_usage(old_slab_id)
            {
                let bytes = held.entry(reason).or_default();
                *bytes = bytes.saturating_add(total.saturating_sub(live));
            }
        }
        // Only an index removal credits bytes. Replayed or deferred unlinks credit zero.
        report.reclaimed_bytes = self.unlinked_bytes.swap(0, Ordering::Relaxed);
        Ok((report, partial))
    }

    fn compact_single_slab(
        &self,
        old_slab_id: SlabRef,
        report: &mut CompactReport,
    ) -> Result<Option<&'static str>> {
        // Live content moves only into slabs of the same binding, planned under
        // the conditions the slab was opened for. Unknown or unmet: it stays.
        let live = self.cas.slab_live_extents(old_slab_id).unwrap_or(0) > 0;
        let binding = match self.directory.binding(old_slab_id) {
            Some(binding) => binding,
            None if live => return Ok(Some("binding")),
            None => Arc::new(SlabBinding::General),
        };
        if live && !self.open_compaction_packer(&binding)? {
            return Ok(Some("placement"));
        }
        // Never drain an active packer slab: its stripes are write-pinned only as they are
        // packed. Once rotated/sealed away a slab is never reactivated, and every stripe packed
        // for it was pinned under its packer before this check, so `begin_drain_slab` waits for
        // all of them. Both packers are released before waiting (lock order:
        // `packer -> compaction_packer -> base_pins.state`).
        {
            let packer = self.packer.lock();
            let comp_packer = self.compaction_packer.lock();
            if packer.active_slab_id() == old_slab_id
                || comp_packer
                    .as_ref()
                    .is_some_and(|cp| cp.active_slab_id() == old_slab_id)
            {
                return Ok(Some("active"));
            }
        }
        // Yield this candidate while a reader, writer or handoff pins it.
        // The drain still synchronizes against a pin taken after this check.
        if self.cas.slab_pinned(old_slab_id) {
            return Ok(Some("slab_pin"));
        }
        // Moving and retiring are ledger decisions.
        let _pass = self.passes.lock();
        let Some(lanes) = self.move_plan()? else {
            return Ok(Some("lane_ownership"));
        };
        let moved = self.close_and_move(old_slab_id, &binding, &lanes, report);
        if moved.is_err() {
            // A refusal ends with the pass; a later tick retries this.
            let _ = self.give_up_passes();
        }
        moved.map(|()| None)
    }

    fn close_and_move(
        &self,
        old_slab_id: SlabRef,
        binding: &Arc<SlabBinding>,
        lanes: &Lanes,
        report: &mut CompactReport,
    ) -> Result<()> {
        let (ledger, plan) = &lanes[0];
        // Read before the live entries: a pass planned while an earlier decision
        // is undecided is then refused by its guard on the list.
        let listed = self.cas.forwards.read().retired_list();
        let version = retired_version(&listed);
        // Closed first in every other lane: whoever leads one later has
        // projected it, so it neither deduplicates nor packs into the slab.
        for (lane, plan) in &lanes[1..] {
            if plan.epoch.term.is_some() {
                let before = lane.closed()?;
                let held = before.as_deref().unwrap_or_default();
                let after = Some(closed_with(held, old_slab_id, version));
                let key = CLOSED_KEY.to_vec();
                lane.decide(plan, &[Write { key, before, after }])?;
            }
        }
        self.delta_index.invalidate_slab(old_slab_id);
        let mut live_extents = self.cas.begin_drain_slab(old_slab_id);
        let _reopen = ReopenDrained(self, old_slab_id);
        // Stripes and their rows come out in offset order.
        live_extents.sort_unstable_by_key(|(_, ptr, _)| ptr.byte_offset);
        type StripeLiveChunks = BTreeMap<u32, (Arc<StripeRecord>, Vec<ExtentPtr>)>;
        let mut by_stripe: StripeLiveChunks = BTreeMap::new();
        for (_, old_ptr, _rc) in live_extents {
            let record = self
                .directory
                .lookup_stripe(old_slab_id, old_ptr.byte_offset)?;
            by_stripe
                .entry(record.header.logical_offset)
                .or_insert_with(|| (record, Vec::new()))
                .1
                .push(old_ptr);
        }

        // Live chunks move as they are stored: a delta keeps naming its base,
        // whose new place the resolver knows.
        let mut sources: Vec<ExtentPtr> = Vec::new();
        let mut staged_chunks: Vec<StagedChunk> = Vec::new();
        for (record, stripe_extents) in by_stripe.values() {
            let stripe_bytes = self.read_verified_stripe_payload(record)?;
            for &old_ptr in stripe_extents {
                let stored = old_ptr
                    .byte_offset
                    .checked_sub(record.header.logical_offset)
                    .and_then(|start| {
                        let start = start as usize;
                        stripe_bytes.get(start..start + old_ptr.stored_len as usize)
                    })
                    .ok_or_else(|| {
                        Error::Corruption("compaction extent exceeds verified stripe bounds".into())
                    })?;
                staged_chunks.push(StagedChunk {
                    content_id: old_ptr.content_id,
                    codec: old_ptr.codec,
                    raw_len: old_ptr.raw_len,
                    stored_len: old_ptr.stored_len,
                    delta_base: old_ptr.delta_base,
                    stored_bytes: stored.to_vec(),
                    unique_idx: sources.len() as u32,
                    refs: 1,
                });
                sources.push(old_ptr);
            }
        }

        // Pin compaction destination slabs while `compaction_packer` is held (before unlocking),
        // keeping those write pins through `MetaWal` commit so reclamation cannot claim them.
        let mut slab_pins = self.cas.slab_write_pins();
        let packed = match staged_chunks.is_empty() {
            true => Vec::new(),
            false => {
                let mut guard = self.compaction_packer.lock();
                let packer = self.compaction_packer_for(&mut guard, binding);
                self.pack_chunks(packer, staged_chunks, &mut slab_pins)?
            }
        };
        let epoch = self.cas.epoch();
        let ready = self.append_staged_stripes(packed, epoch, None, &mut slab_pins)?;
        let new_stripes: Vec<_> = ready.iter().map(|s| Arc::clone(&s.record)).collect();
        if let Err(err) = self.publish_moved_stripes(&new_stripes) {
            self.record_abandoned_records(new_stripes.iter().map(Arc::as_ref));
            return Err(err);
        }
        // Each chunk goes from its own place, in source offset order, to its own.
        let mut moved: Vec<(ExtentPtr, ExtentPtr)> = Vec::with_capacity(sources.len());
        for staged in &ready {
            let items = staged.extents.iter().zip(&staged.meta);
            moved.extend(items.map(|(new, &(item, _))| (sources[item as usize], *new)));
        }
        moved.sort_unstable_by_key(|(old, _)| old.byte_offset);
        let rows = self.cas.forwards.read().plan(listed, old_slab_id, &moved);
        // Projecting the decision moves the entries and drops the old slab.
        ledger.decide(plan, &rows)?;
        drop(slab_pins);
        report.relocated_extents += moved.len();

        // Physical shard unlinks execute strictly AFTER durable MetaWal commit and are replayed
        // idempotently on restart if interrupted.
        self.drain_pending_shard_deletes()?;

        report.compacted_slabs += 1;
        Ok(())
    }

    /// Stripes written for a move are recorded before it is decided, so a
    /// refused decision leaves them for the next pass to retire.
    fn publish_moved_stripes(&self, stripes: &[Arc<StripeRecord>]) -> Result<()> {
        self.checkpoint_wal_if_needed()?;
        let _published = self.publication(stripes.iter().map(|record| &*record.location))?;
        if let Some(wal) = &self.wal {
            return wal.apply_stripes(&self.directory, &self.cas, stripes);
        }
        for rec in stripes {
            self.directory.enter(Arc::clone(rec), &self.cas);
        }
        Ok(())
    }

    /// The compaction packer, replaced when it fills slabs of another binding.
    fn compaction_packer_for<'a>(
        &self,
        guard: &'a mut Option<StripePacker>,
        binding: &Arc<SlabBinding>,
    ) -> &'a mut StripePacker {
        if guard.as_ref().is_some_and(|p| p.binding() != binding) {
            *guard = None;
        }
        guard.get_or_insert_with(|| {
            StripePacker::with_shared_seq(
                self.origin,
                self.replica_prefix,
                Arc::clone(&self.next_local_seq),
                Arc::clone(binding),
            )
        })
    }

    /// Whether the present members meet what `binding` asks of a new slab.
    fn open_compaction_packer(&self, binding: &Arc<SlabBinding>) -> Result<bool> {
        let mut guard = self.compaction_packer.lock();
        let packer = self.compaction_packer_for(&mut guard, binding);
        self.ensure_open_packer_slab(packer);
        match self.ensure_plan_for_slab(packer.active_slab_id(), binding) {
            Ok(_) => Ok(true),
            Err(Error::ResourceExhausted(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Idempotently unlink all physical slab shards recorded in the durable pending-delete queue,
    /// persisting `CompleteDeleteSlab` to `MetaWal` after every shard of a queued slab is deleted.
    pub fn drain_pending_shard_deletes(&self) -> Result<usize> {
        if self.wal.is_some() && !self.pending_deletes.lock().is_empty() {
            let _ = self.checkpoint_wal_if_needed();
        }
        let pending: Vec<SlabRef> = self.pending_deletes.lock().keys().copied().collect();
        let mut completed = 0usize;
        let mut first_err: Option<Error> = None;
        for slab_id in pending {
            let Some(guard) = self.cas.try_claim_pending_delete(slab_id) else {
                continue;
            };
            match self.execute_pending_slab_delete(slab_id, guard, true) {
                Ok(deleted) => completed += usize::from(deleted),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(completed)
    }

    /// Count of slabs currently queued for physical shard deletion after compaction commit.
    pub fn pending_shard_delete_count(&self) -> usize {
        self.pending_deletes.lock().len()
    }
}
