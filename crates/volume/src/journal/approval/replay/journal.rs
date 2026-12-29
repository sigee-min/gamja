//! Recovery, checkpointing, fencing, and status queries for [`ApprovalJournal`].

use super::{
    ApprovalJournal, Checkpoint, Decision, Payload, PendingStatus, ProjectionOrigin,
    log::{durable_streams, log_end},
    merge::{APPROVAL_CHECKPOINT_KEY_BYTES, Frontier, Replay, checkpoint_key, merge},
};
use crate::journal::{
    BUFFER_CHARGE, BarrierCounts, Record, SLOTS, Shard,
    format::{CHECKPOINT_KEY_BYTES, CURSOR_VALUE_BYTES, Cursor},
    trim::head_delete_cost,
};
use crate::{
    Error, Result, Store, Transaction,
    budget::WriteCost,
    fault::{WritePhase, must_fence},
};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fences for checkpoint & replication gates.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};

static NEXT_JOURNAL_INSTANCE: AtomicU64 = AtomicU64::new(1);

// Callers leave three puts and 256 bytes. A single advancing lane can use
// the idle lane's slot for an origin. Reserve any further puts during apply.
const LANE_BYTES: usize = CHECKPOINT_KEY_BYTES + CURSOR_VALUE_BYTES;
const ORDER_BYTES: usize = APPROVAL_CHECKPOINT_KEY_BYTES + super::merge::FRONTIER_HEADER;
const fn checkpoint_tail(lanes: usize, origins: usize) -> WriteCost {
    WriteCost {
        operations: 1 + lanes + origins * ProjectionOrigin::WRITE_COST.operations,
        bytes: ORDER_BYTES + lanes * LANE_BYTES + origins * ProjectionOrigin::WRITE_COST.bytes,
    }
}

const HEADROOM: WriteCost = WriteCost {
    operations: checkpoint_tail(2, 0).operations,
    bytes: 256,
};
const _: () = assert!(checkpoint_tail(2, 0).bytes <= HEADROOM.bytes);

impl ApprovalJournal {
    /// Another checkpoint already holds the checkpoint lock (transient contention).
    pub const CHECKPOINT_BUSY: &'static str = "approval checkpoint is busy";
    /// The visible lane frontier moved while the checkpoint cut was read (transient contention).
    pub const CHECKPOINT_CUT_CHANGED: &'static str = "approval checkpoint cut changed";
    /// Lane 0 has no free slot for a replicated batch until a checkpoint runs (capacity).
    pub const LANE_NEEDS_CHECKPOINT_SPACE: &'static str =
        "Store approval lane needs checkpoint space";
    /// No lane has a free slot until a checkpoint runs (capacity).
    pub const LANES_NEED_CHECKPOINT_SPACE: &'static str =
        "Store approval lanes need checkpoint space";
    /// The records need more tree pages than are free of claims until a checkpoint runs.
    pub const PAGES_NEED_CHECKPOINT_SPACE: &'static str =
        "Store approval needs metadata pages; delete data or grow if a checkpoint frees none";
    /// Not even the oldest pending approval fits one checkpoint transaction (permanent:
    /// retrying the same checkpoint cannot make progress).
    pub const CHECKPOINT_UNFIT: &'static str = "first approval does not fit a checkpoint";
    // A follower can reach the settlement window before a physical lane fills.
    // Its next checkpoint folds the leader's already-projected release prefix.
    pub(super) const SETTLEMENT_WINDOW: &'static str = "approval settlement window";
    const NEEDS_CHECKPOINT: [&'static str; 5] = [
        Self::SETTLEMENT_WINDOW,
        Self::PAGES_NEED_CHECKPOINT_SPACE,
        Self::LANE_NEEDS_CHECKPOINT_SPACE,
        Self::LANES_NEED_CHECKPOINT_SPACE,
        Shard::NEEDS_CHECKPOINT,
    ];

    pub(super) fn checkpoint_space_exhausted(sentinel: &'static str) -> Error {
        debug_assert!(Self::NEEDS_CHECKPOINT.contains(&sentinel));
        Error::ResourceExhausted(sentinel.into())
    }

    /// Returns `true` when `error` is the checkpoint-lock busy sentinel.
    pub fn is_checkpoint_busy(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(m) if m == Self::CHECKPOINT_BUSY)
    }

    /// Returns `true` when a checkpoint (or the raw writer it needs) failed on transient
    /// contention and the SAME checkpoint call should be retried after backoff.
    pub fn is_checkpoint_contention(error: &Error) -> bool {
        Self::is_checkpoint_busy(error)
            || matches!(error, Error::ResourceExhausted(m) if m == Self::CHECKPOINT_CUT_CHANGED)
            || Store::is_raw_writer_contention(error)
    }

    /// Reject a request whose approval can never fit one checkpoint transaction
    /// under the configured write limit. The limit is static, so the identical
    /// request can never succeed: this is a request rejection (`InvalidArgument`,
    /// [`RetryClass::Permanent`](crate::fault::RetryClass::Permanent)), not
    /// backpressure. `what` names the approval kind, e.g. `"S3"`.
    pub fn request_unfit(what: &str) -> Error {
        Error::InvalidArgument(format!("{what} approval does not fit a checkpoint").into())
    }

    /// Returns `true` when a checkpoint cannot make progress because its first approval
    /// does not fit one checkpoint transaction.
    pub fn is_checkpoint_unfit(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(m) if m == Self::CHECKPOINT_UNFIT)
    }

    /// Returns `true` when an append/apply failed only because journal slots are exhausted:
    /// running a checkpoint frees space and the rejected operation may be retried.
    pub fn needs_checkpoint(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(m)
            if Self::NEEDS_CHECKPOINT.contains(&m.as_ref()))
    }

    /// Opens the exact pair of lanes and derives the next order from durable state.
    /// The caller publishes the replayed view only after recovery succeeds.
    pub fn recover(
        mut lanes: [Shard; 2],
        cost: super::PageCost,
        mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<Self> {
        if !Arc::ptr_eq(&lanes[0].store, &lanes[1].store)
            || lanes[0].identity.shard == lanes[1].identity.shard
        {
            return Err(Error::InvalidArgument(
                "approval lanes must be distinct in one Store".into(),
            ));
        }
        // Both lanes must publish the same first cause before either fence
        // becomes observable, including failures inside physical batch I/O.
        lanes[1].sync.first_failure = lanes[0].sync.first_failure.clone();
        let snapshot = lanes[0].store.snapshot()?;
        let mut streams = durable_streams(&lanes)?;
        let key = checkpoint_key(&lanes);
        let frontier = Frontier::read(snapshot.get(&key)?.as_deref())?;
        let (checkpoint_order, checkpoint_term) = (frontier.order, frontier.term);
        frontier.validate(&snapshot)?;
        if checkpoint_order == 0 && streams.iter().any(|stream| stream.cursor.sequence != 0) {
            return Err(Error::Corruption(
                "approval checkpoint is missing its order".into(),
            ));
        }
        drop(snapshot);
        let _memory = lanes[0].store.reserve_memory(lanes.len() * BUFFER_CHARGE)?;
        let ends = streams.each_ref().map(|s| s.cursor);
        let mut next = checkpoint_order;
        let (_, local, _, _) = merge(&mut streams, usize::MAX, |_, record, d| {
            if d.order > checkpoint_order {
                if next.checked_add(1) != Some(d.order) {
                    return Err(Error::corruption("approval checkpoint boundary"));
                }
                next = d.order;
            }
            Ok(record.mutation()[super::HEADER - 1] == 0)
        })?;
        let (last_order, last_term) = log_end(&lanes, (checkpoint_order, checkpoint_term))?;
        if last_order.saturating_sub(frontier.retired) > super::merge::WINDOW {
            return Err(Error::corruption("approval retention window"));
        }
        let journal = Self {
            proven: Default::default(),
            release: Default::default(),
            hold: Default::default(),
            pages: super::pages::Ledger::new(&lanes[0].store, cost)?,
            lanes,
            origins: parking_lot::Mutex::new(std::array::from_fn(|_| {
                vec![None; SLOTS as usize].into_boxed_slice()
            })),
            active: AtomicU8::new(0),
            order: AtomicU64::new(last_order),
            retired: AtomicU64::new(frontier.retired),
            term: AtomicU64::new(last_term),
            projected: AtomicU64::new(checkpoint_order),
            visible: ends.map(|cut| AtomicU64::new(cut.sequence)),
            instance: NEXT_JOURNAL_INSTANCE.fetch_add(1, Ordering::Relaxed),
            truncation_generation: AtomicU64::new(0),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence serializing journal checkpointing.
            checkpoint: Mutex::new(()),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for proof-slot scans and cursor advancement.
            scan: Mutex::default(),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for replication ordering.
            replication_gate: Default::default(),
        };
        journal.recount_pages()?;
        journal.project_through(local, &mut apply)?;
        Ok(journal)
    }

    #[cfg(test)]
    pub(in crate::journal::approval) fn checkpoint<'store>(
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

    /// Prepare against the captured lane prefixes before taking the Store writer.
    pub(in crate::journal::approval) fn checkpoint_prepared<'store, C>(
        &'store self,
        maximum: usize,
        prepare: impl FnOnce([u64; 2]) -> Result<C>,
        mut apply: impl FnMut(
            &C,
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<(Transaction<'store>, bool)>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.healthy()?;
        self.require_writable()?;
        let store = &self.lanes[0].store;
        if maximum == 0
            || maximum.saturating_add(HEADROOM.operations) > store.limits().max_write_operations
        {
            return Err(Error::InvalidArgument(
                "approval checkpoint batch outside Store limits".into(),
            ));
        }
        let _checkpoint = self
            .checkpoint
            .try_lock()
            .map_err(|_| Error::ResourceExhausted(Self::CHECKPOINT_BUSY.into()))?;
        // Each frontier is monotone. Two equal observations describe one common
        // instant, so the cut cannot contain a dependent without its predecessor.
        let read_cut = || {
            self.visible
                .each_ref()
                .map(|lane| lane.load(Ordering::SeqCst))
        };
        let visible = read_cut();
        if visible != read_cut() {
            return Err(Error::ResourceExhausted(
                Self::CHECKPOINT_CUT_CHANGED.into(),
            ));
        }
        let mut streams = [
            Replay::new(&self.lanes[0], visible[0])?,
            Replay::new(&self.lanes[1], visible[1])?,
        ];
        let starts = streams.each_ref().map(|stream| stream.cursor);
        let idle = starts.each_ref().map(|cursor| cursor.sequence) == visible;
        // Settlement can retire a retained receipt without a new record.
        if idle && self.retired.load(Ordering::Acquire) == self.projected.load(Ordering::Acquire) {
            return Ok(self.checkpoint_result(starts, 0));
        }
        let _memory = store.reserve_memory(self.lanes.len() * BUFFER_CHARGE)?;
        store.sync_projection()?;
        let context = prepare(visible)?;
        // The checkpoint lock pins the visible proofs until the new cut is installed.
        let _proofs = [streams[0].pin(maximum)?, streams[1].pin(maximum)?];
        let mut tx = store.begin_write()?;
        tx.mandatory();
        let limit = store.limits().write_limit();
        let key = checkpoint_key(&self.lanes);
        let mut frontier = Frontier::read(tx.get_committed(&key)?.as_deref())?;
        if idle {
            frontier.write(&mut tx, &key, limit)?;
            if tx.has_pending_prefix(&[]) {
                tx.commit()?;
                self.retired.store(frontier.retired, Ordering::Release);
            }
            return Ok(self.checkpoint_result(starts, 0));
        }
        let mut pending_heads = [
            self.lanes[0].pending_heads_through(&tx, visible[0])?,
            self.lanes[1].pending_heads_through(&tx, visible[1])?,
        ];
        // Only the exact participant receipt covers an edit.
        let mut origins = std::collections::BTreeMap::new();
        let mut advanced = [false; 2];
        let mut writer = Some(tx);
        let (count, last_order, last_term, ends) =
            merge(&mut streams, maximum, |payload, record, decision| {
                let route = (record.mutation()[super::HEADER - 1] == super::DESTINATION)
                    .then(|| decision.route_binding())
                    .transpose()?;
                let lane = payload.lane();
                let seq = record.sequence();
                let retire_count = pending_heads[lane]
                    .iter()
                    .take_while(|head| head.retire_at <= seq)
                    .count();
                let retire_cost = head_delete_cost(retire_count);
                let mut tx = writer
                    .take()
                    .ok_or_else(|| Error::Corruption("missing checkpoint writer".into()))?;
                let mut id = [0; 32];
                let mut pending = None;
                if !decision.is_barrier() && !contracts::storage::is_shard_route(decision.mutation)
                {
                    let mark = ProjectionOrigin::from_decision(&decision)?
                        .ok_or_else(|| Error::corruption("checkpoint origin"))?;
                    id = mark.identity;
                    if mark.needs_checkpoint(&tx, origins.get(&id))? {
                        pending = Some(mark);
                    }
                }
                let mut tail = checkpoint_tail(
                    1 + usize::from(advanced[1 - lane]),
                    origins.len() + usize::from(pending.is_some()),
                );
                tail.bytes += super::merge::FRAME_BYTES * (frontier.pending.len() + 1);
                tail.bytes += 32
                    * (frontier.routes.len() + usize::from(route.is_some()))
                        .min(super::merge::WINDOW as usize);
                if !(tx.write_cost() + retire_cost + tail).fits(limit) {
                    writer = Some(tx);
                    return Ok(false);
                }
                let (mut tx, applied) =
                    if decision.is_barrier() || decision.configuration()?.is_some() {
                        (tx, true)
                    } else {
                        tx.set_reserved_write_cost(
                            retire_cost
                                + WriteCost {
                                    operations: tail.operations.saturating_sub(HEADROOM.operations),
                                    bytes: tail.bytes.saturating_sub(HEADROOM.bytes),
                                },
                        );
                        let (mut tx, applied) = apply(&context, tx, payload, record, decision)?;
                        tx.set_reserved_write_cost(WriteCost::default());
                        (tx, applied)
                    };
                if applied {
                    if let Some(digest) = route {
                        if frontier.routes.len() == super::merge::WINDOW as usize {
                            frontier.routes.pop_front();
                        }
                        frontier.routes.push_back(digest);
                    }
                    frontier.pending.push(id);
                    advanced[lane] = true;
                    if let Some(mark) = pending {
                        origins.insert(mark.identity, mark);
                    }
                    for _ in 0..retire_count {
                        let head = pending_heads[lane].pop_front().ok_or_else(|| {
                            Error::Corruption("missing planned batch-head override".into())
                        })?;
                        tx.delete(&head.key)?;
                    }
                }
                writer = Some(tx);
                Ok(applied)
            })?;
        if count == 0 {
            return Err(Error::ResourceExhausted(Self::CHECKPOINT_UNFIT.into()));
        }
        let mut tx = writer.ok_or_else(|| Error::Corruption("missing checkpoint writer".into()))?;
        for mark in origins.into_values() {
            tx.put(&mark.key(), mark.value())?;
        }
        for (index, shard) in self.lanes.iter().enumerate() {
            shard.stage_checkpoint_cursor_only(&mut tx, starts[index], ends[index])?;
            debug_assert!(
                ends[index].sequence == starts[index].sequence
                    || shard
                        .pending_heads_through(&tx, ends[index].sequence)?
                        .is_empty()
            );
        }
        if tx.has_pending_prefix(&key) {
            return Err(Error::corruption(
                "approval checkpoint cursor modified during apply",
            ));
        }
        frontier.order = last_order;
        frontier.term = last_term;
        frontier.write(&mut tx, &key, limit)?;
        if let Err(error) = tx.commit() {
            if store.is_fenced() || must_fence(&error, WritePhase::Staged) {
                self.fence_with("checkpoint_commit", &error);
            }
            return Err(error);
        }
        self.retired.store(frontier.retired, Ordering::Release);
        for (lane, (start, end)) in starts.iter().zip(ends).enumerate() {
            self.release_pages(lane, start.sequence + 1, end.sequence);
        }
        let cut = self.checkpoint_result(ends, count);
        // The root is durable, but neither proof ring may reuse the committed
        // slots until the caller has retired both sides of the read view.
        if let Err(error) = retire(&cut) {
            self.fence_with("checkpoint_retire", &error);
            return Err(Error::OutcomeUnknown(
                format!("approval checkpoint committed but projection retirement failed: {error}")
                    .into(),
            ));
        }
        // Hold the scan lock only while retiring origins and advancing the
        // checkpoint cursor so proof-slot readers never stall behind tx.commit().
        let _scan = self.scan_lock()?;
        {
            let mut index = self.origins.lock();
            for (lane, (start, end)) in starts.iter().zip(ends).enumerate() {
                for seq in start.sequence..end.sequence {
                    index[lane][((seq + 1) % SLOTS) as usize] = None;
                }
            }
        }
        for (shard, end) in self.lanes.iter().zip(ends) {
            match shard.state() {
                Ok(mut state) => state.checkpointed = end,
                Err(error) => {
                    self.fence_with("checkpoint_advance", &error);
                    return Err(Error::OutcomeUnknown(
                        format!("approval checkpoint committed but needs recovery: {error}").into(),
                    ));
                }
            }
        }
        Ok(cut)
    }

    fn checkpoint_result(&self, ends: [Cursor; 2], count: usize) -> Checkpoint {
        Checkpoint {
            store: self.store().id(),
            lanes: std::array::from_fn(|lane| {
                (self.lanes[lane].identity.incarnation, ends[lane].sequence)
            }),
            count,
        }
    }

    pub(in crate::journal::approval) fn fence_with(&self, operation: &'static str, error: &Error) {
        self.lanes[0].fence_with(operation, error);
        self.lanes[1].fence();
    }

    pub(in crate::journal::approval) fn fence(&self) {
        for lane in &self.lanes {
            lane.fence();
        }
    }

    /// First cause retained by this owner, independent of caller-facing errors.
    pub fn journal_failure(&self) -> Option<&crate::journal::JournalFailure> {
        self.lanes[0].sync.first_failure.get()
    }

    pub fn require_healthy(&self) -> Result<()> {
        self.healthy()
    }

    pub(in crate::journal::approval) fn healthy(&self) -> Result<()> {
        if self.store().is_fenced() {
            return Err(crate::transaction::fenced());
        }
        for shard in &self.lanes {
            shard.healthy()?;
        }
        Ok(())
    }

    pub(in crate::journal::approval) fn require_checkpointed(&self) -> Result<()> {
        self.healthy()?;
        for lane in &self.lanes {
            if lane.has_pending()? {
                return Err(Error::Conflict(
                    "shared GC requires checkpointed approval lanes".into(),
                ));
            }
        }
        Ok(())
    }

    /// Report checkpointable (visible but uncheckpointed) record occupancy for each lane.
    ///
    /// Replicated records awaiting commit are excluded: no checkpoint can retire them, so
    /// counting them would only wake the checkpoint worker into empty passes.
    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.healthy()?;
        let mut lanes = [0usize; 2];
        for ((slot, shard), visible) in lanes.iter_mut().zip(&self.lanes).zip(&self.visible) {
            let state = shard.state()?;
            let pending = visible
                .load(Ordering::Acquire)
                .checked_sub(state.checkpointed.sequence)
                .ok_or_else(|| {
                    Error::Corruption(
                        "approval checkpoint sequence exceeds committed sequence".into(),
                    )
                })?;
            *slot = usize::try_from(pending).map_err(|_| {
                Error::Corruption("approval pending count exceeds platform width".into())
            })?;
        }
        Ok(PendingStatus {
            lanes,
            total: lanes[0] + lanes[1],
            max_lane: SLOTS as usize,
            payload: self.lane_payload(),
            hold: self.reuse_hold(),
        })
    }

    pub fn barrier_counts(&self) -> [BarrierCounts; 2] {
        [
            self.lanes[0].barrier_counts(),
            self.lanes[1].barrier_counts(),
        ]
    }

    /// Cumulative proof records read across both physical journal lanes.
    pub fn proof_read_count(&self) -> u64 {
        self.lanes[0].proof_read_count() + self.lanes[1].proof_read_count()
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.store(), store)
    }

    /// Highest durable global approval decision order assigned or applied in this journal.
    pub fn checkpoint_view(&self, order: u64, term: u64) -> Result<crate::Snapshot> {
        let _gate = self.lock_replication_gate()?;
        self.healthy()?;
        let snapshot = self.store().snapshot()?;
        let cut = Frontier::read(snapshot.get(&checkpoint_key(&self.lanes))?.as_deref())?;
        if order == 0 || (cut.order, cut.term) != (order, term) || self.projected_order() != order {
            return Err(Error::conflict("checkpoint differs from decided prefix"));
        }
        cut.validate(&snapshot)?;
        Ok(snapshot)
    }

    pub fn install_checkpoint(
        &self,
        order: u64,
        term: u64,
        local: fn(&[u8]) -> bool,
        mut incoming: impl FnMut() -> Result<Option<(Vec<u8>, Vec<u8>)>>,
    ) -> Result<()> {
        let _gate = self.lock_replication_gate()?;
        let _checkpoint = self
            .checkpoint
            .try_lock()
            .map_err(|_| Error::conflict("checkpoint busy"))?;
        self.healthy()?;
        if order <= self.projected_order() || term == 0 {
            return Err(Error::conflict(
                "snapshot must advance the committed prefix",
            ));
        }
        let mut positions = self.scan_lock()?;
        let key = checkpoint_key(&self.lanes);
        let mut retired = None;
        let first = self.lanes[0].state()?.committed;
        let second = self.lanes[1].state()?.committed;
        let ends = [first, second];
        let cuts = self
            .lanes
            .iter()
            .zip(ends)
            .map(|(lane, end)| {
                let id = lane.identity;
                (id.checkpoint_key().to_vec(), id.encode_cursor(end).to_vec())
            })
            .collect();
        let discard = |key: &[u8]| {
            self.lanes
                .iter()
                .any(|lane| lane.identity.batch_head_start(key).is_some())
        };
        self.store()
            .install_replica_tree(local, cuts, discard, self.last_order() == 0, || {
                let row = incoming()?;
                if let Some((k, v)) = &row {
                    if k.as_slice() == key {
                        let cut = Frontier::read(Some(v))?;
                        if (cut.order, cut.term) != (order, term) {
                            return Err(Error::corruption("checkpoint order mismatch"));
                        }
                        retired = Some(cut.retired);
                    }
                } else if retired.is_none() {
                    return Err(Error::corruption("checkpoint missing its frontier"));
                }
                Ok(row)
            })?;
        *positions = Default::default();
        self.truncation_generation.fetch_add(1, Ordering::Release);
        for (index, end) in ends.into_iter().enumerate() {
            self.lanes[index].state()?.checkpointed = end;
            self.visible[index].store(end.sequence, Ordering::SeqCst);
            self.origins.lock()[index].fill(None);
        }
        drop(positions);
        self.retired
            .store(retired.unwrap_or_default(), Ordering::Release);
        self.term.store(term, Ordering::Release);
        self.order.store(order, Ordering::Release);
        self.projected.store(order, Ordering::Release);
        self.recount_pages()
    }

    pub fn last_order(&self) -> u64 {
        self.order.load(Ordering::Acquire)
    }

    /// Highest durable replicated authority term assigned or applied in this journal.
    pub fn last_term(&self) -> u64 {
        self.term.load(Ordering::Acquire)
    }

    /// Current contiguous visibility frontier sequences on lanes `[0, 1]`.
    pub fn visible_sequences(&self) -> [u64; 2] {
        [
            self.visible[0].load(Ordering::SeqCst),
            self.visible[1].load(Ordering::SeqCst),
        ]
    }

    pub(in crate::journal::approval) fn store(&self) -> &crate::Store {
        &self.lanes[0].store
    }
}
