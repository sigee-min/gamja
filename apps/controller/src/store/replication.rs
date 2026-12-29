use super::{
    COMMAND_MUTATION_TAG, ControllerStore, apply::apply_locked, hook_progress::LoggedCommand,
    save_raft_meta,
};
use crate::store::commands::{ApplyOutcome, ControllerCommand};
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
    ReplicateReply, ReplicatedBatch, ReplicatedEntry,
};
use model::{ChunkId, Error, Result};
use replication::CatchupLog;

pub(super) fn log_last_cursor(
    log: &CatchupLog,
    fallback_order: u64,
    fallback_term: u64,
) -> (u64, AuthorityTerm) {
    log.last_cursor()
        .unwrap_or((fallback_order, AuthorityTerm(fallback_term)))
}

fn log_term_at(
    log: &CatchupLog,
    order: u64,
    applied_order: u64,
    applied_term: u64,
) -> Option<AuthorityTerm> {
    if order == 0 {
        return Some(AuthorityTerm::ZERO);
    }
    if let Some(term) = log.term_at(order) {
        return Some(term);
    }
    if order == applied_order {
        return Some(AuthorityTerm(applied_term));
    }
    None
}

impl ControllerStore {
    /// Build a new `ReplicatedBatch` at `last_log_order + 1` and durably append it to the
    /// segmented `replication::CatchupLog`.
    pub(crate) fn stage_leader_batch(
        &self,
        term: AuthorityTerm,
        command: &ControllerCommand,
    ) -> Result<ReplicatedBatch> {
        let guard = self.lock_inner()?;
        if term.0 < guard.meta.current_term {
            return Err(Error::Conflict("stale leader term during staging".into()));
        }
        let (prev_order, prev_term) = log_last_cursor(
            &guard.log,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        let order = prev_order.checked_add(1).ok_or(Error::ResourceExhausted(
            "controller log order overflow".into(),
        ))?;
        let payload =
            Bytes::from(LoggedCommand::CODEC.encode(&command.logged(guard.allow_loopback_hooks))?);
        let payload_hash = ChunkId::from_bytes(&payload);
        let batch = ReplicatedBatch {
            group: self.group_id,
            term,
            leader: self.replica_id,
            prev_order,
            prev_term,
            entry_term: term,
            leader_commit: guard.meta.committed_order,
            entries: vec![ReplicatedEntry {
                shard_id: 0,
                order,
                epoch: term.0,
                origin_incarnation: self.replica_id.0,
                origin_sequence: order,
                mutation: COMMAND_MUTATION_TAG.to_vec(),
                payload,
                payload_hash,
            }],
        };
        batch.validate()?;
        let committed = guard.meta.committed_order;
        guard.log.append_with_commit_floor(&batch, committed)?;
        self.publish_cursor_snapshot(&guard);
        Ok(batch)
    }

    /// Fetch whole batches strictly after `after_order` from local `replication::CatchupLog`,
    /// bounded by `max_entries` batches and `max_bytes` of payload (at least one batch when any exists).
    pub(crate) fn fetch_batches_after(
        &self,
        after_order: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<Vec<ReplicatedBatch>> {
        let guard = self.lock_inner()?;
        let slice = guard.log.fetch(after_order, max_entries, max_bytes)?;
        Ok(slice.batches)
    }

    /// Follower handler for `QuorumReplica::replicate_batch`:
    /// validates term & log predecessor, fsyncs `catchup.log`, and applies newly committed entries.
    pub(crate) fn handle_replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        batch.validate()?;
        if batch.group != self.group_id {
            return Err(Error::InvalidArgument(
                "replicated batch belongs to another controller group".into(),
            ));
        }

        let mut guard = self.lock_inner()?;
        if batch.term.0 < guard.meta.current_term {
            return Ok(ReplicateReply::StaleTerm {
                current_term: AuthorityTerm(guard.meta.current_term),
            });
        }
        if batch.term.0 > guard.meta.current_term {
            let mut next = guard.meta.clone();
            next.current_term = batch.term.0;
            next.voted_for = None;
            let tx = self.db.begin_write()?;
            save_raft_meta(&tx, &next)?;
            tx.commit()?;
            guard.meta = next;
            self.publish_cursor_snapshot(&guard);
        }

        let (last_order, last_term) = log_last_cursor(
            &guard.log,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        let batch_order = batch.last_order();

        // Already durably present at or below committed_order? Idempotent replay check.
        if batch_order <= guard.meta.committed_order {
            if let Some(existing) = guard.log.get_batch(batch_order)?
                && existing.entries.first().map(|e| e.payload_hash)
                    != batch.entries.first().map(|e| e.payload_hash)
            {
                return Err(Error::Corruption(
                    "committed controller log payload digest conflict".into(),
                ));
            }
            return Ok(ReplicateReply::Accepted {
                term: AuthorityTerm(guard.meta.current_term),
                durable_order: last_order,
            });
        }

        // If follower's log is behind `prev_order`, request catch-up via LogGap.
        if batch.prev_order > last_order {
            return Ok(ReplicateReply::LogGap {
                term: AuthorityTerm(guard.meta.current_term),
                last_durable_order: last_order,
                last_durable_term: last_term,
            });
        }

        // Check predecessor term match; if mismatch on uncommitted suffix, truncate uncommitted tail.
        let prev_term_actual = log_term_at(
            &guard.log,
            batch.prev_order,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        if prev_term_actual != Some(batch.prev_term) {
            // The predecessor diverges from the leader: everything after the commit point is an
            // unverified tail from a deposed term, so drop it and let the leader resend.
            let committed = guard.meta.committed_order;
            let trunc_at = committed.saturating_add(1);
            guard.log.truncate_from(trunc_at, committed)?;
            self.publish_cursor_snapshot(&guard);
            let (new_last, new_term) = log_last_cursor(
                &guard.log,
                guard.meta.applied_order,
                guard.meta.applied_term,
            );
            return Ok(ReplicateReply::LogGap {
                term: AuthorityTerm(guard.meta.current_term),
                last_durable_order: new_last,
                last_durable_term: new_term,
            });
        }

        // The predecessor matches, so the log agrees with the leader through `prev_order`.
        // An existing entry at `batch_order` is kept only when it is this very batch; otherwise
        // the conflicting suffix is replaced (Raft §5.3).
        let mut log_mutated = false;
        if last_order >= batch_order {
            let same = guard
                .log
                .get_batch(batch_order)?
                .is_some_and(|existing| existing.batch_digest() == batch.batch_digest());
            if !same {
                let committed = guard.meta.committed_order;
                guard.log.truncate_from(batch.first_order(), committed)?;
                guard.log.append_with_commit_floor(batch, committed)?;
                log_mutated = true;
            }
        } else {
            let committed = guard.meta.committed_order;
            guard.log.append_with_commit_floor(batch, committed)?;
            log_mutated = true;
        }

        let (new_last_order, _) = log_last_cursor(
            &guard.log,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        // Only entries through `batch_order` are verified against the leader's log; any longer
        // local tail is unverified and must not be committed on the leader's word.
        let target_commit = batch.leader_commit.min(batch_order);
        if target_commit > guard.meta.applied_order {
            apply_locked(
                &self.db,
                &self.snapshot,
                &self.outbox_tx,
                &mut guard,
                target_commit,
            )?;
        } else if log_mutated {
            self.publish_cursor_snapshot(&guard);
        }

        Ok(ReplicateReply::Accepted {
            term: AuthorityTerm(guard.meta.current_term),
            durable_order: new_last_order,
        })
    }

    /// Log cursor `(order, term)` of this replica's commit point, advertised by the leader in
    /// heartbeats so followers can verify it against their own log before committing.
    pub(crate) fn commit_cursor(&self) -> Result<(u64, AuthorityTerm)> {
        let guard = self.lock_inner()?;
        let committed = guard.meta.committed_order;
        let term = log_term_at(
            &guard.log,
            committed,
            guard.meta.applied_order,
            guard.meta.applied_term,
        )
        .ok_or_else(|| {
            Error::Corruption(
                format!("controller commit point {committed} has no recorded term").into(),
            )
        })?;
        Ok((committed, term))
    }

    /// Whether the local log holds an entry at `order` created in `term`. By Log Matching this
    /// also proves the whole prefix through `order` agrees with the log that produced the cursor.
    pub(crate) fn log_matches(&self, order: u64, term: AuthorityTerm) -> Result<bool> {
        let guard = self.lock_inner()?;
        Ok(log_term_at(
            &guard.log,
            order,
            guard.meta.applied_order,
            guard.meta.applied_term,
        ) == Some(term))
    }

    /// Follower commit on a leader heartbeat: advance to `leader_commit` only when the local
    /// entry at that order carries `leader_commit_term`. A missing or divergent entry commits
    /// nothing; the leader repairs the log through `replicate_batch` first.
    pub(crate) fn commit_matching(
        &self,
        leader_commit: u64,
        leader_commit_term: AuthorityTerm,
    ) -> Result<Vec<(u64, ApplyOutcome)>> {
        let mut guard = self.lock_inner()?;
        if leader_commit <= guard.meta.applied_order {
            return Ok(Vec::new());
        }
        let local_term = log_term_at(
            &guard.log,
            leader_commit,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        if local_term != Some(leader_commit_term) {
            return Ok(Vec::new());
        }
        apply_locked(
            &self.db,
            &self.snapshot,
            &self.outbox_tx,
            &mut guard,
            leader_commit,
        )
    }

    /// Advance `committed_order` and deterministically apply all entries up to `target_commit`.
    pub(crate) fn apply_committed_up_to(
        &self,
        target_commit: u64,
    ) -> Result<Vec<(u64, ApplyOutcome)>> {
        let mut guard = self.lock_inner()?;
        let (last_order, _) = log_last_cursor(
            &guard.log,
            guard.meta.applied_order,
            guard.meta.applied_term,
        );
        let capped = target_commit.min(last_order);
        apply_locked(
            &self.db,
            &self.snapshot,
            &self.outbox_tx,
            &mut guard,
            capped,
        )
    }

    /// Serve `QuorumReplica::fetch_log` from the bounded segmented `replication::CatchupLog`.
    pub(crate) fn handle_fetch_log(&self, req: FetchLogRequest) -> Result<FetchLogReply> {
        req.validate()?;
        if req.group != self.group_id {
            return Err(Error::InvalidArgument("FetchLog group mismatch".into()));
        }
        let guard = self.lock_inner()?;
        if req.min_term.0 > guard.meta.current_term {
            return Err(Error::Conflict(
                "controller replica has not observed requested min_term".into(),
            ));
        }
        let max_entries = (req.max_entries as usize).min(MAX_FETCH_LOG_ENTRIES);
        let max_bytes = (req.max_bytes as usize).min(MAX_FETCH_LOG_BYTES);
        let slice = guard.log.fetch(req.after_order, max_entries, max_bytes)?;
        Ok(FetchLogReply {
            source_store: [0; 16],
            term: AuthorityTerm(guard.meta.current_term),
            leader_commit: guard.meta.committed_order,
            earliest_retained_order: slice.earliest_retained_order,
            batches: slice.batches,
            has_more: slice.has_more,
        })
    }
}
