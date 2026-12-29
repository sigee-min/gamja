//! The approval journal as the single durable authority of the Tier 1 replicated log.
//!
//! Every replicated entry (its order, creation term, origin and payload) lives in exactly one
//! place: the journal lanes. Entries above [`ApprovalJournal::projected_order`] are durable but
//! uncommitted: they are invisible to readers, never checkpointed, and remain removable by
//! [`ApprovalJournal::truncate_after`]. Commit makes them visible through
//! [`ApprovalJournal::project_through`], after which they are immutable.

use super::{
    ApprovalJournal, Decision, Payload,
    merge::{Replay, checkpoint_key, decode_checkpoint_cursor, merge, merge_from},
};
use crate::journal::{Record, Shard, format::Cursor};
use crate::{Error, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence shared with the checkpoint lock.
use std::sync::{MutexGuard, atomic::Ordering};

/// One durable replicated journal entry read back for log matching and shipping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub order: u64,
    pub epoch: u64,
    /// Authority term the entry was created in.
    pub term: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: Vec<u8>,
    pub payload_hash: [u8; 32],
    /// Payload bytes, present only when the read asked for them.
    pub payload: Option<Vec<u8>>,
}

/// Opaque journal-owned position after a sequential log read, allowing the next
/// read to resume directly at both lanes without rescanning from the checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogReadCursor {
    order: u64,
    term: u64,
    instance: u64,
    generation: u64,
    incarnations: [[u8; 16]; 2],
    lanes: [Cursor; 2],
}

/// Validated lane cuts only, bounded by the two physical rings. Never skip an entry
/// based on an order alone: streams_from checks identity, generation and lane bounds.
#[derive(Default)]
pub(super) struct Positions(std::collections::BTreeMap<u64, LogReadCursor>);
impl Positions {
    fn remember(&mut self, cursor: LogReadCursor) {
        self.0.insert(cursor.order, cursor);
        if self.0.len() > crate::journal::approval::WINDOW {
            self.0.pop_first();
        }
    }
    fn at(&self, order: u64) -> Option<LogReadCursor> {
        self.0.get(&order).copied()
    }
}

impl LogReadCursor {
    /// Highest approval order covered by this cursor.
    pub fn order(&self) -> u64 {
        self.order
    }

    /// Creation term of [`Self::order`].
    pub fn term(&self) -> u64 {
        self.term
    }
}

/// One sequential page of replicated log entries and the cursor after its last entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRead {
    pub entries: Vec<LogEntry>,
    pub cursor: Option<LogReadCursor>,
}

/// Replay streams over every durable (committed-to-disk) record of both lanes.
///
/// Each lane's state lock is released before the next is taken: both share one lock level.
pub(super) fn durable_streams(lanes: &[Shard; 2]) -> Result<[Replay<'_>; 2]> {
    let first = lanes[0].state()?.committed.sequence;
    let second = lanes[1].state()?.committed.sequence;
    Ok([
        Replay::new(&lanes[0], first)?,
        Replay::new(&lanes[1], second)?,
    ])
}

/// Highest durable `(order, term)` across both lanes, or `base` (the checkpoint) when empty.
pub(super) fn log_end(lanes: &[Shard; 2], base: (u64, u64)) -> Result<(u64, u64)> {
    let mut streams = durable_streams(lanes)?;
    let (count, order, term, _) = merge(&mut streams, usize::MAX, |_, _, d| {
        if d.order > base.0 && d.term < base.1 {
            return Err(Error::corruption("approval checkpoint term"));
        }
        Ok(true)
    })?;
    Ok(if count == 0 {
        base
    } else {
        (base.0.max(order), base.1.max(term))
    })
}

/// Maximum page length and inclusive order fence, independent of checkpoint re-anchoring.
#[derive(Clone, Copy)]
pub struct LogReadLimit {
    pub entries: usize,
    pub through: u64,
}
impl From<usize> for LogReadLimit {
    fn from(entries: usize) -> Self {
        Self {
            entries,
            through: u64::MAX,
        }
    }
}

impl ApprovalJournal {
    /// Highest approval order projected into read views (the locally known committed prefix).
    pub fn projected_order(&self) -> u64 {
        self.projected.load(Ordering::Acquire)
    }

    /// Project every durable record with order `<= order` that is not yet visible, in global
    /// order, and return the new projected order.
    ///
    /// The caller asserts the records are committed. Leadership barriers commit without reaching
    /// `project`. A projection failure after any record was projected fences the journal
    /// ([`Error::OutcomeUnknown`]), as on the primary path.
    pub fn project_through(
        &self,
        order: u64,
        mut project: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<u64> {
        self.healthy()?;
        let before = self.projected.load(Ordering::Acquire);
        if order <= before {
            return Ok(before);
        }
        let _gate = self.lock_replication_gate()?;
        self.project_locked(order, &mut project)
    }

    /// [`Self::project_through`] for a caller already holding the replication gate.
    pub(super) fn project_locked(
        &self,
        order: u64,
        project: &mut impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<u64> {
        let positions = self.scan_lock()?;
        self.healthy()?;
        let target = order.min(self.order.load(Ordering::Acquire));
        let before = self.projected.load(Ordering::Acquire);
        if target <= before {
            return Ok(before);
        }
        let visible = self.visible_sequences();
        let mut projected = before;
        let mut replay_membership = None;
        // A read cursor can also come from an archive or predecessor lookup. Only
        // skip the cut if it exactly represents both currently visible lane ends.
        let hint = positions
            .at(before)
            .filter(|c| c.lanes.map(|lane| lane.sequence) == visible);
        let (mut streams, resumed) = self.streams_from(before, hint)?;
        let (start, term) = resumed.map_or((0, 0), |c| (c.order, c.term));
        // Hold the scan lock until we have consumed the old visible prefix.
        // The replication gate pins the suffix against truncation. An unprojected
        // record cannot be retired, so a callback can safely settle predecessors.
        let mut scan = Some(positions);
        let result = merge_from(
            &mut streams,
            LogReadLimit {
                entries: usize::MAX,
                through: target,
            },
            0,
            start,
            term,
            |payload, record, decision, _| {
                let lane = payload.lane();
                if record.sequence() <= visible[lane] {
                    return Ok(true);
                }
                drop(scan.take());
                let order = decision.order;
                if !decision.is_barrier() {
                    self.project_with_pages(lane, record, || {
                        let Some(raw) = decision.configuration()? else {
                            return project(payload, record, decision);
                        };
                        use contracts::replication::Configuration;
                        let next = Configuration::decode(raw)?;
                        if next.order != order {
                            return Err(Error::corruption("membership order mismatch"));
                        }
                        let read = || {
                            self.store()
                                .get(Configuration::KEY)?
                                .ok_or_else(|| Error::corruption("missing initial membership"))
                        };
                        let current = Configuration::decode(&read()?)?;
                        // A row ahead of the checkpoint must match its exact decision in this prefix.
                        if current.order > order && current.order <= target {
                            replay_membership = Some(current.order);
                            return Ok(());
                        }
                        if current == next {
                            replay_membership = None;
                        }

                        project(payload, record, decision)?;
                        if read()?.as_ref() != raw {
                            return Err(Error::corruption(
                                "membership projection did not install the decision",
                            ));
                        }
                        Ok(())
                    })?;
                }
                if replay_membership.is_some_and(|at| at <= order) {
                    return Err(Error::corruption("membership differs from its decision"));
                }
                // A later decision in this committed batch may depend on the
                // preceding prefix being checkpointable (e.g. a branch cut).
                self.projected.store(order, Ordering::Release);
                self.visible[lane].store(record.sequence(), Ordering::SeqCst);
                projected = order;
                Ok(true)
            },
        );
        let (_, order, term, lanes) = result.map_err(|error| {
            if projected == before && !matches!(error, Error::Corruption(_)) {
                return error;
            }
            self.fence_with("project_log", &error);
            Error::OutcomeUnknown(
                format!("committed approval needs projection replay: {error}").into(),
            )
        })?;
        if projected > before {
            self.scan_lock()?
                .remember(self.position(order, term, lanes));
        }
        Ok(projected)
    }

    /// Read up to `max_entries` durable replicated entries with order `> after_order`.
    ///
    /// When `cursor` matches `after_order` and remains within the current durable, non-truncated
    /// window, the read resumes directly from both lane cursors instead of scanning from the
    /// checkpoint. Payload bytes are read only when `with_payload` is set, bounded by
    /// `max_payload_bytes` (the first entry is always returned). Entries at or below the
    /// checkpoint are no longer held by the journal and are not returned.
    pub fn read_log(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        max_entries: impl Into<LogReadLimit>,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.healthy()?;
        let mut positions = self.scan_lock()?;
        let limit = max_entries.into();
        if limit.entries == 0
            || after_order >= limit.through
            || after_order >= self.order.load(Ordering::Acquire)
        {
            return Ok(LogRead {
                entries: Vec::new(),
                cursor: None,
            });
        }
        let (mut streams, resumed) =
            self.streams_from(after_order, cursor.or_else(|| positions.at(after_order)))?;
        let (start_order, start_term) = resumed.map_or((0, 0), |c| (c.order, c.term));
        let mut entries = Vec::new();
        let mut payload_bytes = 0usize;
        let (_, last_order, last_term, ends) = merge_from(
            &mut streams,
            limit,
            after_order,
            start_order,
            start_term,
            |payload, record, decision, _| {
                if decision.order <= after_order {
                    return Ok(true);
                }
                let (origin_incarnation, origin_sequence) = decision.origin.ok_or_else(|| {
                    Error::Conflict("approval journal record is not a replicated entry".into())
                })?;
                let bytes = if with_payload {
                    let size = usize::try_from(record.payload_bytes()).map_err(|_| {
                        Error::Corruption("approval payload exceeds platform width".into())
                    })?;
                    if !entries.is_empty() && payload_bytes.saturating_add(size) > max_payload_bytes
                    {
                        return Ok(false);
                    }
                    let mut buffer = vec![0; size];
                    payload.read(&mut buffer)?;
                    payload_bytes = payload_bytes.saturating_add(size);
                    Some(buffer)
                } else {
                    None
                };
                entries.push(LogEntry {
                    order: decision.order,
                    epoch: decision.epoch,
                    term: decision.term,
                    origin_incarnation,
                    origin_sequence,
                    mutation: decision.mutation.to_vec(),
                    payload_hash: record.extent().hash(),
                    payload: bytes,
                });
                Ok(true)
            },
        )?;
        let next_cursor = (!entries.is_empty()).then(|| self.position(last_order, last_term, ends));
        if let Some(c) = next_cursor {
            positions.remember(c);
        }
        Ok(LogRead {
            entries,
            cursor: next_cursor,
        })
    }

    /// Creation term of the durable entry at `order` (`Some(0)` for the empty prefix), or `None`
    /// when the entry is not held: beyond the log end, or retired below the checkpoint.
    ///
    /// Terms never decrease along the log, so the checkpointed term is the term of the entry at
    /// exactly the checkpoint order.
    pub fn term_at(&self, order: u64) -> Result<Option<u64>> {
        if order == 0 {
            return Ok(Some(0));
        }
        self.healthy()?;
        let mut positions = self.scan_lock()?;
        let (checkpoint_order, checkpoint_term) = self.checkpoint_cursor()?;
        if order == checkpoint_order {
            return Ok(Some(checkpoint_term));
        }
        if order < checkpoint_order || order > self.order.load(Ordering::Acquire) {
            return Ok(None);
        }
        // Truncation clears positions under this lock. Checkpointed entries were
        // excluded above, so every remaining indexed term is still immutable.
        let hint = positions
            .0
            .range(checkpoint_order..=order)
            .next_back()
            .map(|(_, c)| *c);
        if let Some(c) = hint
            && c.order == order
        {
            return Ok(Some(c.term));
        }
        let (mut streams, resumed) = self.streams_from(hint.map_or(0, |c| c.order), hint)?;
        let (start, term) = resumed.map_or((0, 0), |c| (c.order, c.term));
        merge_from(
            &mut streams,
            LogReadLimit {
                entries: usize::MAX,
                through: order,
            },
            0,
            start,
            term,
            |_, _, decision, lanes| {
                positions.remember(self.position(decision.order, decision.term, lanes));
                Ok(true)
            },
        )?;
        Ok(positions.at(order).map(|c| c.term))
    }

    /// Remove every durable record with order `> order`, on both lanes.
    ///
    /// Only the unprojected (uncommitted) suffix is removable: `order` below
    /// [`Self::projected_order`] is rejected with [`Error::Conflict`]. The removal is crash-safe
    /// (see [`Shard::trim_after`]); a failure part-way fences the journal.
    pub fn truncate_after(&self, order: u64) -> Result<()> {
        self.healthy()?;
        let _gate = self.lock_replication_gate()?;
        let mut positions = self.scan_lock()?;
        self.healthy()?;
        if order >= self.order.load(Ordering::Acquire) {
            return Ok(());
        }
        if order < self.projected.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "cannot truncate committed approval records".into(),
            ));
        }
        let mut cuts: [Option<u64>; 2] = [None, None];
        {
            let mut streams = durable_streams(&self.lanes)?;
            merge(&mut streams, usize::MAX, |payload, record, decision| {
                let lane = payload.lane();
                if decision.order > order && cuts[lane].is_none() {
                    cuts[lane] = Some(record.sequence());
                }
                Ok(true)
            })?;
        }
        positions.0.clear();
        self.truncation_generation.fetch_add(1, Ordering::Release);
        let visible = self.visible_sequences();
        for (lane, cut) in cuts.into_iter().enumerate() {
            let Some(first_removed) = cut else {
                continue;
            };
            if first_removed <= visible[lane] {
                self.fence();
                return Err(Error::Corruption(
                    "uncommitted approval record is already visible".into(),
                ));
            }
            self.lanes[lane]
                .trim_after(first_removed - 1)
                .map_err(|error| {
                    self.fence_with("truncate", &error);
                    Error::OutcomeUnknown(
                        format!("approval truncation interrupted: {error}").into(),
                    )
                })?;
        }
        let (last_order, last_term) = log_end(&self.lanes, self.checkpoint_cursor()?)?;
        self.term.store(last_term, Ordering::Release);
        self.order.store(last_order, Ordering::Release);
        self.recount_pages()
    }

    /// Hold the scan lock so no proof slot of the scanned window is reused mid-read.
    #[allow(clippy::disallowed_types)]
    pub(super) fn scan_lock(&self) -> Result<MutexGuard<'_, Positions>> {
        self.scan.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval scan lock poisoned".into())
        })
    }

    fn position(&self, order: u64, term: u64, lanes: [Cursor; 2]) -> LogReadCursor {
        LogReadCursor {
            order,
            term,
            instance: self.instance,
            generation: self.truncation_generation.load(Ordering::Acquire),
            incarnations: [
                self.lanes[0].identity.incarnation,
                self.lanes[1].identity.incarnation,
            ],
            lanes,
        }
    }

    fn streams_from(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
    ) -> Result<([Replay<'_>; 2], Option<LogReadCursor>)> {
        let Some(candidate) = cursor else {
            return Ok((durable_streams(&self.lanes)?, None));
        };
        if candidate.order != after_order
            || candidate.instance != self.instance
            || candidate.generation != self.truncation_generation.load(Ordering::Acquire)
            || candidate.incarnations
                != [
                    self.lanes[0].identity.incarnation,
                    self.lanes[1].identity.incarnation,
                ]
        {
            return Ok((durable_streams(&self.lanes)?, None));
        }
        let first = {
            let state = self.lanes[0].state()?;
            (state.checkpointed.sequence, state.committed.sequence)
        };
        let second = {
            let state = self.lanes[1].state()?;
            (state.checkpointed.sequence, state.committed.sequence)
        };
        let bounds = [first, second];
        let in_window =
            bounds
                .iter()
                .zip(candidate.lanes.iter())
                .all(|(&(checkpointed, committed), lane)| {
                    (checkpointed..=committed).contains(&lane.sequence)
                });
        if !in_window {
            return Ok((durable_streams(&self.lanes)?, None));
        }
        Ok((
            [
                Replay::from_cursor(&self.lanes[0], candidate.lanes[0], bounds[0].1)?,
                Replay::from_cursor(&self.lanes[1], candidate.lanes[1], bounds[1].1)?,
            ],
            Some(candidate),
        ))
    }

    fn checkpoint_cursor(&self) -> Result<(u64, u64)> {
        let snapshot = self.store().snapshot()?;
        decode_checkpoint_cursor(snapshot.get(&checkpoint_key(&self.lanes))?.as_deref())
    }
}
