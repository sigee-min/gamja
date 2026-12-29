//! Quorum batch replication dispatch, vote tracking, read fence, and commit settlement.

use super::{
    QuorumCoordinator,
    state::{BatchGuard, PeerCommand, VoteOutcome, VoteState},
};
use contracts::replication::{
    AuthorityTerm, Configuration, Disks, Member, ReadFenceRequest, ReplicaId, ReplicatedBatch,
    ReplicatedEntry,
};
use model::{Error, Result};
use std::sync::{Arc, atomic::Ordering};

impl QuorumCoordinator {
    /// Pre-write authority check invoked BEFORE local disk durability in `Runtime::dispatch_batch`.
    /// Cleanly returns `Error::Conflict` if this Primary has stepped down or is draining.
    pub fn begin_batch(&self) -> Result<AuthorityTerm> {
        if self.shared.is_draining() {
            return Err(Error::conflict("primary is draining; retry after handoff"));
        }
        if self.shared.is_deposed() {
            return Err(Error::Conflict(
                format!(
                    "Tier 1 primary (term {}) stepped down; current term is {}",
                    self.shared.identity.term,
                    self.current_term()
                )
                .into(),
            ));
        }
        Ok(self.shared.identity.term)
    }

    /// Pre-write authority check returning an RAII guard that keeps `planned_step_down`
    /// waiting until the admitted batch settles.
    pub fn begin_batch_guard(&self) -> Result<(AuthorityTerm, BatchGuard)> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if lifecycle.changing || self.pending.lock().is_some() {
            return Err(Error::conflict("membership change in progress; retry"));
        }
        if lifecycle.draining {
            return Err(Error::conflict("primary is draining; retry after handoff"));
        }
        if self.shared.is_deposed() {
            return Err(Error::Conflict(
                format!(
                    "Tier 1 primary (term {}) stepped down; current term is {}",
                    self.shared.identity.term,
                    self.current_term()
                )
                .into(),
            ));
        }
        lifecycle.in_flight += 1;
        Ok((
            self.shared.identity.term,
            BatchGuard {
                change: false,
                shared: self.shared.clone(),
            },
        ))
    }

    /// Construct a contiguous [`ReplicatedBatch`] from locally durable primary entries and
    /// replicate it across the Tier 1 quorum.
    pub fn replicate_entries(&self, entries: Vec<ReplicatedEntry>) -> Result<()> {
        let (prev_order, prev_term) = {
            let guard = self
                .shared
                .lifecycle
                .last_cursor
                .lock()
                .map_err(|_| Error::OutcomeUnknown("quorum cursor lock poisoned".into()))?;
            *guard
        };
        let batch = ReplicatedBatch {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            prev_order,
            prev_term,
            entry_term: self.shared.identity.term,
            leader_commit: self.shared.progress.committed_order.load(Ordering::Acquire),
            entries,
        };
        self.replicate_batch(batch)
    }

    /// Replicate `batch` (already durable in the local approval journal) in parallel to
    /// `r - 1` followers, returning `Ok(())` once `1 + accepted >= q` and the committed
    /// entries are archived.
    ///
    /// Nothing is archived before quorum: the archive holds committed entries only, derived
    /// from the journal by [`crate::ReplicatedLog::archive_through`].
    pub fn replicate_batch(&self, batch: ReplicatedBatch) -> Result<()> {
        self.commit_batch(batch, &self.configuration())
    }
    fn commit_batch(&self, batch: ReplicatedBatch, voters: &Configuration) -> Result<()> {
        self.validate_batch_identity(&batch)?;
        let _in_flight = self.enter_replication_in_flight()?;

        #[cfg(any(test, feature = "test-diagnostics"))]
        let _round = self.trace_round(batch.last_order(), false);
        let last_order = batch.last_order();
        let batch_term = batch.term;

        if !self.shared.peers.is_empty() {
            let shared_batch = Arc::new(batch);
            // Retransmit the same durable entries once inside the two-RPC
            // election timeout. A higher term always ends the round.
            let replicate = || {
                let votes = self.fan_out_votes(|votes| PeerCommand::Replicate {
                    batch: shared_batch.clone(),
                    votes,
                });
                self.settle_votes(&votes, QuorumRound::Replicate, voters)
            };
            replicate().or_else(|error| {
                if self.shared.is_deposed() {
                    Err(error)
                } else {
                    replicate()
                }
            })?;
            #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
            if let Some(network) = &self.config.network {
                network.committed(&shared_batch);
            }
        }
        self.shared
            .storage
            .log
            .archive_through(last_order)
            .map_err(|error| {
                Error::OutcomeUnknown(
                    format!("Tier 1 batch committed but archiving it failed: {error}").into(),
                )
            })?;
        self.advance_committed(last_order, batch_term);
        Ok(())
    }

    pub fn add_learner(&self, member: Member, disks: Disks, retiring: ReplicaId) -> Result<()> {
        let mut next = self.configuration().as_ref().clone();
        if !next.learners.is_empty() || !next.joint.is_empty() {
            return Err(Error::conflict("membership change in progress"));
        }
        if next.retired.contains(&member.replica) {
            return Err(Error::conflict("replaced replica cannot rejoin"));
        }
        if !next.voters.contains_key(&retiring) {
            return Err(Error::conflict("expected an outgoing voter"));
        }
        next.retiring = Some(retiring);
        next.disks.insert(member.replica, disks);
        next.learners.insert(member.replica, member.store);
        self.order_configuration(next)
    }

    pub fn withdraw_learner(&self, member: contracts::replication::Member) -> Result<()> {
        let mut next = self.configuration().as_ref().clone();
        if next.learners.remove(&member.replica) != Some(member.store) {
            return Err(Error::conflict("learner is not enrolled"));
        }
        next.disks.remove(&member.replica);
        next.retiring = None;
        self.order_configuration(next)
    }
    pub fn add_disk(
        &self,
        owner: Member,
        disk: ReplicaId,
        store: contracts::slab::StoreId,
    ) -> Result<()> {
        let mut next = self.configuration().as_ref().clone();
        if next.retiring.is_some() || next.voters.get(&owner.replica) != Some(&owner.store) {
            return Err(Error::conflict("disk addition requires a stable voter"));
        }
        let inventory = next
            .disks
            .get_mut(&owner.replica)
            .ok_or_else(|| Error::conflict("missing disk inventory"))?;
        if inventory.insert(disk, store).is_some() {
            return Err(Error::conflict("disk already registered"));
        }
        self.order_configuration(next)
    }
    pub fn enter_joint(&self) -> Result<()> {
        self.order_configuration(self.configuration().joint_configuration()?)
    }
    pub fn finalize_configuration(&self) -> Result<()> {
        self.order_configuration(self.configuration().final_configuration()?)
    }

    pub(super) fn order_configuration(&self, mut next: Configuration) -> Result<()> {
        let (_, mut change) = self.begin_batch_guard()?;
        {
            let mut state = self
                .shared
                .lifecycle
                .state
                .lock()
                .map_err(|_| Error::outcome_unknown("quorum lifecycle lock poisoned"))?;
            if state.changing || state.draining {
                return Err(Error::conflict(
                    "membership change or drain in progress; retry",
                ));
            }
            state.changing = true;
            change.change = true;
            let deadline = std::time::Instant::now() + self.config.rpc_timeout;
            while state.in_flight > 1 {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(Error::conflict("membership drain timed out; retry"));
                }
                state = self
                    .shared
                    .wait_lifecycle_timeout(state, remaining)
                    .map_err(|_| Error::outcome_unknown("membership drain lock poisoned"))?
                    .0;
            }
        }
        let _order = self.lock_batch_order();
        let current = self.configuration();
        let log = self.replicated_log();
        let last = log.last_log()?.order;
        if last != self.committed_order() {
            return Err(Error::conflict(
                "unsettled approval before membership change",
            ));
        }
        next.order = last
            .checked_add(1)
            .ok_or_else(|| Error::conflict("replication order exhausted"))?;
        next.final_order = if !next.joint.is_empty() {
            None
        } else if !current.joint.is_empty()
            || (current.retiring.is_none()
                && next.retiring.is_none()
                && current.disks != next.disks)
        {
            Some(next.order)
        } else {
            current.final_order
        };
        current.require_successor(&next)?;
        if !next.joint.is_empty() && !next.joint.contains_key(&self.replica()) {
            return Err(Error::conflict("transfer leadership before replacement"));
        }
        if !next.is_voter(self.replica())
            || next.joint.keys().chain(next.learners.keys()).any(|id| {
                *id != self.replica() && !self.shared.peers.iter().any(|p| p.replica == *id)
            })
        {
            return Err(Error::conflict(
                "missing member endpoint or leadership transfer",
            ));
        }
        if !next.joint.is_empty() {
            use contracts::replication::{Ballot, BallotReply};
            let cursor = log.last_log()?;
            let request = contracts::controller::VoteRequest {
                group: self.group(),
                term: self.term(),
                candidate: self.replica(),
                last_term: cursor.term,
                last_order: last,
            };
            let learner = self
                .peers
                .iter()
                .find(|peer| current.learners.contains_key(&peer.replica))
                .ok_or_else(|| Error::conflict("missing learner"))?;
            let expected = crate::state::Installed::new(next.clone())?;
            let proof = crate::election::ballots(
                &self.config,
                std::slice::from_ref(learner),
                Ballot::Verify(request, next.clone()),
            )?;
            if !matches!(proof.as_slice(),[(id,BallotReply::Verified(member,digest))] if *id==member.replica && current.learners.get(id)==Some(&member.store) && *digest==expected.id())
            {
                return Err(Error::conflict(
                    "learner did not verify the proposed membership",
                ));
            }
        }
        let batch = {
            let _apply = log.apply_lock.lock();
            self.begin_batch()?;
            self.append_control(Some(&next))?
        };
        let voters = if next.joint.is_empty() {
            current.as_ref().clone()
        } else {
            next
        };
        *self.pending.lock() = Some((batch, voters));
        self.settle_membership()
    }

    fn settle_membership(&self) -> Result<()> {
        let Some((batch, voters)) = self.pending.lock().clone() else {
            return Ok(());
        };
        let order = batch.last_order();
        if self.committed_order() < order {
            self.commit_batch(batch.clone(), &voters)?;
        }
        {
            let log = self.replicated_log();
            let _apply = log.apply_lock.lock();
            self.begin_batch()?;
            log.commit_through(order)?;
        }
        self.announce_control(batch, &voters)?;
        self.publish_configuration()?;
        self.pending.lock().take();
        Ok(())
    }

    pub fn heartbeat(&self, timeout: std::time::Duration) -> Result<()> {
        self.expire_checkpoint();
        let result = if self.pending.lock().is_some() {
            let _order = self.lock_batch_order();
            self.settle_membership()
        } else {
            self.begin_batch()?;
            let order = self.committed_order();
            let batch = Arc::new(ReplicatedBatch {
                group: self.group(),
                leader: self.replica(),
                term: self.term(),
                entry_term: self.term(),
                prev_order: order,
                prev_term: self.term(),
                leader_commit: order,
                entries: Vec::new(),
            });
            let votes = self.fan_out_votes(|votes| PeerCommand::Replicate {
                batch: batch.clone(),
                votes,
            });
            self.settle_votes(&votes, QuorumRound::ReadFence, &self.configuration())
        };
        let now = self.checkpoint_time().as_millis() as u64;
        if result.is_err()
            && now.saturating_sub(self.last_quorum.load(Ordering::Acquire))
                >= timeout.as_millis() as u64
        {
            self.step_down(self.term());
        }
        result
    }

    pub(crate) fn publish_configuration(&self) -> Result<()> {
        let next = self
            .shared
            .storage
            .state
            .installed()?
            .ok_or_else(|| Error::corruption("missing projected membership"))?;
        if !next.is_voter(self.replica())
            || next.store(self.replica())
                != Some(self.shared.storage.state.member(self.replica()).store)
        {
            return Err(Error::conflict("leader left the voter configuration"));
        }
        self.shared.identity.configuration.store(next);
        self.transfer.lock().take();
        Ok(())
    }

    /// Advertise the committed barrier even if the group has no client traffic.
    pub(crate) fn announce_control(
        &self,
        mut barrier: ReplicatedBatch,
        voters: &Configuration,
    ) -> Result<()> {
        if self.shared.peers.is_empty() {
            return Ok(());
        }
        barrier.leader_commit = barrier.last_order();
        let batch = Arc::new(barrier);
        let votes = self.fan_out_votes(|votes| PeerCommand::Replicate {
            batch: batch.clone(),
            votes,
        });
        self.settle_votes(&votes, QuorumRound::Replicate, voters)
    }

    /// Execute a linearizable quorum read fence (no disk sync on peers).
    /// Returns `Ok(())` once `1 + confirmed >= q`; steps down and returns `Conflict` on `StaleTerm`.
    ///
    /// The fence is admitted under the lifecycle lock exactly like a write batch: a fence
    /// admitted after `planned_step_down` started draining fails with `Conflict`, and an
    /// admitted fence stays counted in `in_flight` until its quorum round settles, so
    /// step-down can neither queue its handoff barrier ahead of the fence's RPCs nor
    /// finalize while the fence may still confirm this primary's lease.
    pub fn read_fence(&self, read_order: u64) -> Result<()> {
        let (_term, _in_flight) = self.begin_batch_guard()?;
        if self.shared.peers.is_empty() {
            return Ok(());
        }
        let request = ReadFenceRequest {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            // The read index is never above the commit index: followers adopt it as committed.
            read_order: read_order
                .min(self.shared.progress.committed_order.load(Ordering::Acquire)),
        };
        request.validate()?;
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _round = self.trace_round(request.read_order, true);
        let votes = self.fan_out_votes(|votes| PeerCommand::ReadFence { request, votes });
        self.settle_read_fence_votes(&votes)
    }

    fn validate_batch_identity(&self, batch: &ReplicatedBatch) -> Result<()> {
        batch.validate()?;
        if batch.group != self.shared.identity.group
            || batch.term != self.shared.identity.term
            || batch.entry_term != self.shared.identity.term
            || batch.leader != self.shared.identity.replica
        {
            return Err(Error::InvalidArgument(
                "ReplicatedBatch identity does not match QuorumCoordinator".into(),
            ));
        }
        if self.shared.is_deposed() {
            return Err(Error::OutcomeUnknown(
                "Tier 1 primary stepped down before quorum replication".into(),
            ));
        }
        Ok(())
    }

    fn enter_replication_in_flight(&self) -> Result<BatchGuard> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() {
            return Err(Error::OutcomeUnknown(
                "Tier 1 primary stepped down before quorum replication".into(),
            ));
        }
        lifecycle.in_flight += 1;
        Ok(BatchGuard {
            change: false,
            shared: self.shared.clone(),
        })
    }

    pub(super) fn fan_out_votes(
        &self,
        mut build_cmd: impl FnMut(Arc<VoteState>) -> PeerCommand,
    ) -> Arc<VoteState> {
        let members = self.shared.identity.configuration.load_full();
        let votes = VoteState::new(self.replica(), self.shared.peers.len(), members.id());
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        if let Some(network) = &self.config.network {
            let deadline = network.now() + self.shared.identity.rpc_timeout.as_millis() as u64;
            for (track, peer) in self.shared.peers.iter().zip(&self.peers) {
                if members.store(peer.replica).is_none() {
                    votes.record_failure();
                    continue;
                }
                let (shared, track, client) =
                    (self.shared.clone(), track.clone(), peer.client.clone());
                let command = build_cmd(votes.clone());
                network.send(
                    self.replica(),
                    peer.replica,
                    Arc::new(move |discard_reply| {
                        // Lost replies and retransmissions still reach the real follower, but cannot vote.
                        let vote = |v: &Arc<VoteState>| {
                            if discard_reply {
                                VoteState::new(shared.identity.replica, 1, v.configuration)
                            } else {
                                v.clone()
                            }
                        };
                        match &command {
                            PeerCommand::Replicate { batch, votes } => {
                                super::worker::handle_peer_replicate(
                                    &shared,
                                    &track,
                                    client.as_ref(),
                                    batch,
                                    &[vote(votes)],
                                )
                            }
                            PeerCommand::ReadFence { request, votes } => {
                                super::worker::handle_peer_read_fence(
                                    &shared,
                                    &track,
                                    client.as_ref(),
                                    *request,
                                    &vote(votes),
                                )
                            }
                            _ => unreachable!(),
                        }
                    }),
                );
            }
            network.run_until(deadline);
            return votes;
        }
        for peer in &self.shared.peers {
            if members.store(peer.replica).is_none() {
                votes.record_failure();
                continue;
            }
            let queued = peer.queue.try_push(build_cmd(votes.clone()));
            if !queued {
                peer.reachable.store(false, Ordering::Release);
                votes.record_failure();
            }
        }
        votes
    }

    fn settle_read_fence_votes(&self, votes: &VoteState) -> Result<()> {
        self.settle_votes(votes, QuorumRound::ReadFence, &self.configuration())
    }

    /// Wait for `votes` and apply the single vote-outcome policy: step down on a
    /// higher term, fence on a poisoned vote, and report [`QuorumRound::failure`].
    fn settle_votes(
        &self,
        votes: &VoteState,
        round: QuorumRound,
        voters: &Configuration,
    ) -> Result<()> {
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _quorum = crate::trace::start(crate::trace::Stage::Quorum);
        let timeout = self.shared.identity.rpc_timeout;
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        let timeout = if self.config.network.is_some() {
            std::time::Duration::ZERO
        } else {
            timeout
        };
        let outcome = votes.wait(voters, timeout);
        #[cfg(any(test, feature = "test-diagnostics"))]
        match outcome {
            VoteOutcome::TimedOut => crate::trace::report(crate::trace::Failure::Timeout),
            VoteOutcome::QuorumReached => {}
            _ => crate::trace::report(crate::trace::Failure::Quorum),
        }
        match outcome {
            VoteOutcome::StaleTerm(higher) => self.shared.handle_stale_term(higher),
            VoteOutcome::Poisoned => self.shared.fence_poisoned(),
            VoteOutcome::QuorumReached => {
                if let Some(presence) = &self.presence
                    && !self.is_stepped_down()
                {
                    presence.heard(self.shared.identity.term, self.shared.identity.replica);
                }
                self.last_quorum
                    .store(self.checkpoint_time().as_millis() as u64, Ordering::Release);
            }
            VoteOutcome::QuorumLost | VoteOutcome::TimedOut => {}
        }
        match round.failure(&outcome, self.shared.identity.term, voters) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn advance_committed(&self, last_order: u64, term: AuthorityTerm) {
        match self.shared.lifecycle.last_cursor.lock() {
            Ok(mut cursor) => {
                if last_order > cursor.0 {
                    *cursor = (last_order, term);
                }
            }
            Err(_) => {
                self.shared.fence_poisoned();
                return;
            }
        }
        self.shared
            .progress
            .committed_order
            .fetch_max(last_order, Ordering::AcqRel);
    }
}

/// What a quorum round asked the followers to establish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuorumRound {
    /// Replicate locally durable entries.
    Replicate,
    /// Confirm leadership for a linearizable read.
    ReadFence,
}

impl QuorumRound {
    /// The single vote-outcome -> [`Error`] mapping; `None` when quorum was reached.
    ///
    /// The vote outcome names what went wrong; the round decides the kind:
    /// * `Replicate`: the entries are already durable on this primary and may
    ///   have reached some followers, so a failed round leaves the write's
    ///   outcome unknown ([`Error::OutcomeUnknown`]).
    /// * `ReadFence`: the round has no side effect. Leadership was not confirmed,
    ///   so the read is refused (fail closed) with a definite [`Error::Conflict`]
    ///   the caller may retry against the current primary.
    ///
    /// A poisoned vote fences the coordinator, so both rounds report it as
    /// [`Error::OutcomeUnknown`].
    fn failure(
        self,
        outcome: &VoteOutcome,
        term: AuthorityTerm,
        voters: &Configuration,
    ) -> Option<Error> {
        let read = self == Self::ReadFence;
        let need = || {
            let majority = |n| format!("{} of {n}", contracts::replication::quorum_size(n));
            let current = majority(voters.voters.len());
            if voters.joint.is_empty() {
                current
            } else {
                format!(
                    "{current} and {} in the joint set",
                    majority(voters.joint.len())
                )
            }
        };
        let message = match outcome {
            VoteOutcome::QuorumReached => return None,
            VoteOutcome::Poisoned => {
                return Some(Error::OutcomeUnknown(if read {
                    "Tier 1 read fence vote lock poisoned".into()
                } else {
                    "Tier 1 quorum vote lock poisoned".into()
                }));
            }
            VoteOutcome::StaleTerm(higher) if read => {
                format!("Tier 1 primary (term {term}) deposed during read fence by term {higher}")
                    .into()
            }
            VoteOutcome::StaleTerm(higher) => {
                format!("Tier 1 primary (term {term}) deposed by higher term {higher}").into()
            }
            VoteOutcome::QuorumLost if read => {
                format!("Tier 1 read fence lost quorum (need {})", need()).into()
            }
            VoteOutcome::QuorumLost => {
                format!("Tier 1 quorum unreachable (need {})", need()).into()
            }
            VoteOutcome::TimedOut if read => "Tier 1 read fence timed out".into(),
            VoteOutcome::TimedOut => "Tier 1 quorum replication timed out".into(),
        };
        Some(match self {
            Self::Replicate => Error::OutcomeUnknown(message),
            Self::ReadFence => Error::Conflict(message),
        })
    }
}
