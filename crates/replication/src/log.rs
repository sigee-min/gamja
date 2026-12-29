//! The Tier 1 replicated log: one authority and one derived archive.
//!
//! The approval journal (behind [`ApprovalApplyPort`]) is the single durable authority of every
//! replicated entry: its order, creation term, origin and payload. [`CatchupLog`] is only an
//! archive derived from it, written by the elected member from journal reads and
//! holding nothing but committed entries. Because the archive never holds an entry the journal
//! could still remove, and the journal never checkpoints an entry the archive does not yet hold,
//! the two cannot disagree after a crash at any point:
//!
//! * `checkpoint <= projected <= committed` inside the journal (see
//!   `volume::journal::approval::ApprovalJournal::projected_order`);
//! * `archive.last >= checkpoint`, since commit archives before it projects;
//! * truncation never reaches below [`ReplicatedLog::committed_floor`].
//!
//! Leader gap repair uses [`ReplicatedLog::read`]. Peer pulls use only the committed archive.

use crate::catchup::FetchSlice;
use crate::{CatchupLog, leader_match::LeaderMatch};
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, Configuration, LogCursor, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, ReplicaGroupId,
    ReplicaId, ReplicatedBatch, ReplicatedEntry, decode_shard_route, encode_shard_route,
};
use contracts::slab::SlabRef;
use model::{ChunkId, Error, Result};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
};
use volume::journal::approval::{ApprovalJournal, LogEntry, LogRead, ReplicatedRecord};

/// One logical mutation emitted by a secondary `MicroStoreShard` (`shard_id > 0`)
/// to be sequenced and quorum-replicated through Shard 0's Raft log.
pub struct RoutedShardItem<'a> {
    pub epoch: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: &'a [u8],
    pub payload: Bytes,
}

/// What a member proved, held until the decision relying on it is durable.
pub struct BodyProof<'a>(Box<dyn Fn() -> Result<()> + 'a>);

impl<'a> BodyProof<'a> {
    pub fn new(validate: impl Fn() -> Result<()> + 'a) -> Self {
        Self(Box::new(validate))
    }

    pub fn validate(&self) -> Result<()> {
        (self.0)()
    }
}

/// The body this member cannot prove. A missing, unknown or different body is
/// a refusal that names it, never a skip.
#[derive(Debug, PartialEq, Eq)]
pub struct BodyRefusal {
    pub slab: SlabRef,
    pub shard: Option<u8>,
}

impl BodyRefusal {
    pub fn of(error: &Error) -> Option<&Self> {
        match error {
            Error::Backend(cause) => cause.downcast_ref(),
            _ => None,
        }
    }
}

impl std::fmt::Display for BodyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "body unproved: slab {}", self.slab)?;
        match self.shard {
            Some(shard) => write!(f, " shard {shard}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for BodyRefusal {}

/// Narrow hexagonal port onto the local approval journal (`pool::approval::Runtime`).
pub trait ApprovalApplyPort: Send + Sync {
    fn lane(&self) -> &Arc<crate::lane::Lane>;
    fn checkpoint_view(&self, cursor: LogCursor) -> Result<volume::Snapshot>;
    fn install_checkpoint(&self, cursor: LogCursor, rows: &mut crate::CheckpointRows)
    -> Result<()>;

    /// Rebuild local pins before the first archive anchor, including on interrupted install.
    fn restore_checkpoint(&self) -> Result<()>;

    /// Read back every body that `entries` assign to this member under `under`.
    fn verify_bodies(
        &self,
        under: &Configuration,
        entries: &[ReplicatedEntry],
    ) -> Result<BodyProof<'_>>;

    /// The same for the bodies that the applied rows already name.
    fn verify_stored(&self, under: &Configuration) -> Result<BodyProof<'_>>;

    /// Leadership requires proven journal references and enough metadata space
    /// for outstanding reservations.
    fn require_leadable(&self) -> Result<()> {
        Ok(())
    }

    /// Highest durable approval order held on this local replica (committed or not).
    fn last_order(&self) -> u64;

    /// Creation term of the highest durable approval order (`0` before the first term).
    fn last_term(&self) -> u64;

    /// Highest order projected into read views: the locally applied committed prefix.
    fn projected_order(&self) -> u64;

    /// Run each attempt outside the capacity wait so it can acquire its own log lock.
    fn wait_for_append(&self, attempt: &mut dyn FnMut() -> Result<bool>) -> Result<()> {
        self.retry_with_checkpoint(attempt)
    }

    /// Under log ordering locks, retry immediately only while checkpoints advance.
    fn retry_with_checkpoint(&self, attempt: &mut dyn FnMut() -> Result<bool>) -> Result<()> {
        for _ in 0..8 {
            if attempt()? || self.checkpoint(self.checkpoint_batch_limit())? == 0 {
                return Ok(());
            }
        }
        attempt().map(drop)
    }

    /// Durably append a contiguous batch of replicated records as uncommitted log entries.
    fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize>;

    /// Durably append an uncommitted leadership barrier created in `term`; returns its order.
    fn append_control(
        &self,
        term: u64,
        config: Option<&contracts::replication::Configuration>,
    ) -> Result<u64>;

    /// Project every held entry through `order` (the caller asserts it is committed).
    fn project_through(&self, order: u64) -> Result<u64>;

    /// Remove the uncommitted suffix after `order`; refuses to cross the projected order.
    fn truncate_after(&self, order: u64) -> Result<()>;

    /// Read held entries after `after_order` (entries below the checkpoint are not held),
    /// bounded by the inclusive end order even when the checkpoint advances.
    fn read_log(
        &self,
        after_order: u64,
        through: u64,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead>;

    /// Creation term of the held entry at `order` (`Some(0)` for order `0`).
    fn term_at(&self, order: u64) -> Result<Option<u64>>;

    /// Recommended maximum number of records to checkpoint per retry step.
    fn checkpoint_batch_limit(&self) -> usize;

    /// Checkpoint up to `maximum` projected records, returning the number checkpointed.
    fn checkpoint(&self, maximum: usize) -> Result<usize>;

    /// Wake the background checkpoint worker if checkpointable records crossed the threshold.
    fn notify_checkpoint_if_needed(&self);
}

impl dyn ApprovalApplyPort + '_ {
    pub fn with_append_room<T>(&self, attempt: impl FnMut() -> Result<T>) -> Result<T> {
        self.try_append(attempt, |step| self.wait_for_append(step))
    }

    pub fn with_routed_room<T>(&self, attempt: impl FnMut() -> Result<T>) -> Result<T> {
        self.try_append(attempt, |step| self.retry_with_checkpoint(step))
    }

    fn try_append<T>(
        &self,
        mut attempt: impl FnMut() -> Result<T>,
        retry: impl FnOnce(&mut dyn FnMut() -> Result<bool>) -> Result<()>,
    ) -> Result<T> {
        let mut result = Err(Error::Conflict("append was never attempted".into()));
        retry(&mut || {
            result = attempt();
            Ok(!result
                .as_ref()
                .is_err_and(ApprovalJournal::needs_checkpoint))
        })?;
        result
    }
}

/// The replicated log of one replica: the journal authority plus its committed archive.
pub struct ReplicatedLog {
    group: ReplicaGroupId,
    replica: ReplicaId,
    /// `Weak` because the runtime owns the coordinator that owns this log.
    journal: Weak<dyn ApprovalApplyPort>,
    archive: Arc<CatchupLog>,
    /// Serializes archive extension and projection so commit progresses in one order.
    commit: Mutex<()>,
    /// Follower lock order: apply, commit, journal. Truncation invalidates the same proof fences consume.
    pub(super) apply_lock: Mutex<LeaderMatch>,
}

impl ReplicatedLog {
    pub fn new(
        group: ReplicaGroupId,
        replica: ReplicaId,
        journal: &Arc<dyn ApprovalApplyPort>,
        archive: Arc<CatchupLog>,
    ) -> Result<Arc<Self>> {
        group.validate()?;
        replica.validate()?;
        Ok(Arc::new(Self {
            group,
            replica,
            journal: Arc::downgrade(journal),
            archive,
            commit: Mutex::default(),
            apply_lock: Mutex::default(),
        }))
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.group
    }

    pub fn archive(&self) -> &Arc<CatchupLog> {
        &self.archive
    }

    pub(crate) fn journal(&self) -> Result<Arc<dyn ApprovalApplyPort>> {
        self.journal.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown("approval runtime of replicated log closed".into())
        })
    }

    /// Raft cursor of the last held entry (creation term, order).
    pub fn last_log(&self) -> Result<LogCursor> {
        let journal = self.journal()?;
        Ok(LogCursor::new(
            AuthorityTerm(journal.last_term()),
            journal.last_order(),
        ))
    }

    /// Highest order this replica knows committed: projected or archived. Never truncated.
    pub fn committed_floor(&self) -> Result<u64> {
        Ok(self
            .journal()?
            .projected_order()
            .max(self.archive.last_order()))
    }

    /// Creation term of the entry at `order`, from the committed archive or else the journal.
    pub fn term_at(&self, order: u64) -> Result<Option<AuthorityTerm>> {
        let journal = self.journal()?;
        if order == 0 {
            return Ok(Some(AuthorityTerm(0)));
        }
        if let Some(term) = self.archive.term_at(order) {
            return Ok(Some(term));
        }
        Ok(journal.term_at(order)?.map(AuthorityTerm))
    }

    pub(crate) fn archive_proposal(&self, batch: &ReplicatedBatch) -> Result<u64> {
        let _commit = self.commit.lock();
        let order = batch.last_order();
        if self.term_at(order)? != Some(batch.entry_term) {
            return Err(Error::outcome_unknown(
                "proposal no longer matches the durable log",
            ));
        }
        self.archive_locked(order)
    }
    /// Append a leadership barrier created in `term` after the held log end.
    ///
    /// Returns the cursor the barrier follows and the barrier as a shippable entry. Like every
    /// appended entry it is uncommitted until a quorum of `term` holds it.
    pub fn append_control(
        &self,
        term: AuthorityTerm,
        config: Option<&contracts::replication::Configuration>,
    ) -> Result<(LogCursor, ReplicatedEntry)> {
        let _commit = self.commit.lock();
        let prev = self.last_log()?;
        let order = self.journal()?.append_control(term.get(), config)?;
        if order != prev.order + 1 {
            return Err(Error::Corruption(
                "leadership barrier does not follow the held log end".into(),
            ));
        }
        let mut held = self.held_entries(prev.order, order)?;
        match (held.pop(), held.is_empty()) {
            (Some((held_term, barrier)), true) if held_term == term => Ok((prev, barrier)),
            _ => Err(Error::Corruption(
                "leadership barrier read back differs from its append".into(),
            )),
        }
    }

    /// Commit every held entry through `order`: archive it, then project it into read views.
    pub fn commit_through(&self, order: u64) -> Result<u64> {
        let _commit = self.commit.lock();
        self.archive_locked(order)?;
        self.journal()?.project_through(order)
    }

    /// Append a batch of `GJS1`-wrapped entries for secondary shard `shard_id > 0` onto the
    /// authoritative Raft journal (retrying with checkpoints if the journal needs space) and
    /// return the contiguous shippable [`ReplicatedEntry`] list with assigned global orders.
    pub fn append_routed_entries(
        &self,
        shard_id: u32,
        term: AuthorityTerm,
        items: &[RoutedShardItem<'_>],
    ) -> Result<Vec<ReplicatedEntry>> {
        if shard_id == 0 || items.is_empty() {
            return Err(Error::InvalidArgument(
                "routed shard replication requires shard_id > 0 and non-empty items".into(),
            ));
        }
        let _commit = self.commit.lock();
        let journal = self.journal()?;
        let base_order = journal.last_order();
        let wrapped: Vec<Vec<u8>> = items
            .iter()
            .map(|item| encode_shard_route(shard_id, item.mutation))
            .collect();
        let records: Vec<ReplicatedRecord<'_>> = items
            .iter()
            .zip(wrapped.iter())
            .enumerate()
            .map(|(idx, (item, encoded_mutation))| ReplicatedRecord {
                order: base_order + 1 + idx as u64,
                epoch: item.epoch,
                term: term.get(),
                origin_incarnation: item.origin_incarnation,
                origin_sequence: item.origin_sequence,
                mutation: encoded_mutation,
                payload: item.payload.as_ref(),
            })
            .collect();
        if journal.with_routed_room(|| journal.append_replicated_batch(&records))? != records.len()
        {
            return Err(Error::OutcomeUnknown(
                "incomplete routed record append".into(),
            ));
        }
        let mut entries = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            entries.push(ReplicatedEntry {
                shard_id,
                order: base_order + 1 + idx as u64,
                epoch: item.epoch,
                origin_incarnation: item.origin_incarnation,
                origin_sequence: item.origin_sequence,
                mutation: item.mutation.to_vec(),
                payload_hash: ChunkId::from_bytes(&item.payload),
                payload: item.payload.clone(),
            });
        }
        Ok(entries)
    }

    /// Remove the uncommitted suffix after `order`. Committed entries are never removed.
    pub fn truncate_after(&self, order: u64) -> Result<()> {
        self.truncate_locked(order, &mut self.apply_lock.lock())
    }

    pub(super) fn truncate_locked(&self, order: u64, proof: &mut LeaderMatch) -> Result<()> {
        let _commit = self.commit.lock();
        let floor = self.committed_floor()?;
        if order < floor {
            return Err(Error::Conflict(
                format!(
                    "replicated log truncation after {order} would remove committed order {floor}"
                )
                .into(),
            ));
        }
        proof.truncate(order);
        self.journal()?.truncate_after(order)
    }

    fn archive_locked(&self, order: u64) -> Result<u64> {
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _stage = crate::trace::start(crate::trace::Stage::Archive);

        let journal = self.journal()?;
        let target = order;
        if target > journal.last_order() {
            return Err(Error::Corruption(
                format!(
                    "commit through order {target} exceeds the held log end {}",
                    journal.last_order()
                )
                .into(),
            ));
        }
        let mut carried_prev_term: Option<AuthorityTerm> = None;
        loop {
            let archived = self.archive.last_order();
            if archived >= target {
                return Ok(archived);
            }
            let remaining = usize::try_from(target - archived).unwrap_or(usize::MAX);
            let limit = remaining.min(MAX_BATCH_ENTRIES);
            let read = journal.read_log(archived, target, limit, MAX_BATCH_BYTES, true)?;
            let mut entries: VecDeque<LogEntry> = read.entries.into();
            let Some(first) = entries.front() else {
                return Err(Error::Corruption(
                    "approval journal lost entries the replicated archive still needs".into(),
                ));
            };
            if (archived != 0 && first.order != archived + 1) || first.order > target {
                return Err(Error::Corruption(
                    "approval journal retired entries the replicated archive does not hold".into(),
                ));
            }
            let mut prev_order = first.order - 1;
            let mut prev_term = match carried_prev_term {
                Some(term) if prev_order == archived => term,
                _ => self.prev_term(prev_order)?,
            };
            while entries.front().is_some_and(|entry| entry.order <= target) {
                let mut batch = self.batch_from(prev_order, prev_term, &mut entries, target)?;
                batch.leader_commit = batch.last_order();
                self.archive.append(&batch)?;
                prev_order = batch.last_order();
                prev_term = batch.entry_term;
            }
            carried_prev_term = Some(prev_term);
        }
    }

    fn prev_term(&self, prev_order: u64) -> Result<AuthorityTerm> {
        self.term_at(prev_order)?.ok_or_else(|| {
            Error::Corruption(
                format!("replicated log holds no term for predecessor order {prev_order}").into(),
            )
        })
    }

    /// One contiguous single-term batch from the head of `entries`, bounded by `through`.
    fn batch_from(
        &self,
        prev_order: u64,
        prev_term: AuthorityTerm,
        entries: &mut VecDeque<LogEntry>,
        through: u64,
    ) -> Result<ReplicatedBatch> {
        let entry_term = AuthorityTerm(entries.front().map_or(0, |entry| entry.term));
        let mut batch = ReplicatedBatch {
            group: self.group,
            term: entry_term,
            leader: self.replica,
            prev_order,
            prev_term,
            entry_term,
            leader_commit: 0,
            entries: Vec::new(),
        };
        let mut bytes = 0usize;
        while let Some(entry) = entries.front() {
            let size = entry.payload.as_ref().map_or(0, Vec::len);
            if entry.order > through
                || entry.term != entry_term.get()
                || batch.entries.len() >= MAX_BATCH_ENTRIES
                || (!batch.entries.is_empty() && bytes.saturating_add(size) > MAX_BATCH_BYTES)
            {
                break;
            }
            bytes = bytes.saturating_add(size);
            if let Some(entry) = entries.pop_front() {
                batch.entries.push(replicated_entry(entry)?);
            }
        }
        batch.validate()?;
        Ok(batch)
    }

    /// Read held entries strictly after `after_order` as shippable batches.
    ///
    /// The committed prefix comes from the archive once the journal checkpointed it; the rest
    /// comes from the journal itself. Batches carry this replica's committed floor as
    /// `leader_commit` and must be re-wrapped with [`ReplicatedBatch::with_authority`].
    pub fn read(
        &self,
        after_order: u64,
        max_batches: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        self.read_through(after_order, u64::MAX, max_batches, max_bytes)
    }

    pub(super) fn read_through(
        &self,
        after_order: u64,
        through: u64,
        max_batches: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        let journal = self.journal()?;
        let committed = self.committed_floor()?;
        let last = journal.last_order().min(through);
        if after_order < self.archive.last_order() {
            let mut slice =
                self.archive
                    .fetch_through(after_order, last, max_batches, max_bytes)?;
            slice.has_more |= slice
                .batches
                .last()
                .is_some_and(|batch| batch.last_order() < last);
            return Ok(slice);
        }
        let earliest_retained_order = self.archive.earliest_retained_order();
        let mut slice = FetchSlice {
            earliest_retained_order,
            batches: Vec::new(),
            has_more: false,
        };
        if after_order >= last {
            return Ok(slice);
        }
        let mut entries: VecDeque<LogEntry> = journal
            .read_log(
                after_order,
                last,
                max_batches.saturating_mul(MAX_BATCH_ENTRIES),
                max_bytes,
                true,
            )?
            .entries
            .into();
        match entries.front() {
            Some(first) if first.order == after_order + 1 => {}
            Some(first) => {
                return Err(CatchupLog::cursor_pruned_error(after_order, first.order));
            }
            None => return Err(CatchupLog::cursor_pruned_error(after_order, last)),
        }
        let mut prev_order = after_order;
        let mut prev_term = self.prev_term(after_order)?;
        while !entries.is_empty() && slice.batches.len() < max_batches {
            let mut batch = self.batch_from(prev_order, prev_term, &mut entries, u64::MAX)?;
            batch.leader_commit = committed;
            prev_order = batch.last_order();
            prev_term = batch.entry_term;
            slice.batches.push(batch);
        }
        slice.has_more = prev_order < last;
        Ok(slice)
    }

    /// Every held entry in `(after_order, through]` with its creation term, in order.
    pub fn held_entries(
        &self,
        after_order: u64,
        through: u64,
    ) -> Result<Vec<(AuthorityTerm, ReplicatedEntry)>> {
        let mut held = Vec::new();
        let mut cursor = after_order;
        while cursor < through {
            let slice = self.read_through(cursor, through, MAX_BATCH_ENTRIES, MAX_BATCH_BYTES)?;
            if slice.batches.is_empty() {
                break;
            }
            for batch in slice.batches {
                for entry in batch.entries {
                    if entry.order != cursor + 1 {
                        return Err(Error::Corruption(
                            "replicated log read is not contiguous".into(),
                        ));
                    }
                    cursor = entry.order;
                    held.push((batch.entry_term, entry));
                }
            }
        }
        if cursor < through {
            return Err(Error::Corruption(
                format!("replicated log does not hold orders through {through}").into(),
            ));
        }
        Ok(held)
    }
}

fn replicated_entry(entry: LogEntry) -> Result<ReplicatedEntry> {
    let payload = entry
        .payload
        .ok_or_else(|| Error::Corruption("replicated log entry read without its payload".into()))?;
    let (shard_id, mutation) = match decode_shard_route(&entry.mutation) {
        Some((shard_id, inner)) => (shard_id, inner.to_vec()),
        None => (0, entry.mutation),
    };
    Ok(ReplicatedEntry {
        shard_id,
        order: entry.order,
        epoch: entry.epoch,
        origin_incarnation: entry.origin_incarnation,
        origin_sequence: entry.origin_sequence,
        mutation,
        payload: Bytes::from(payload),
        payload_hash: ChunkId(entry.payload_hash),
    })
}
