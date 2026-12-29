//! Tier 1 `QuorumReplica` implementation for deterministic follower apply,
//! monotonic authority term fencing, `ReadFence`, and `FetchLog` catch-up sync.

mod learner;
use super::{
    ApprovalApplyPort, CatchupLog, LeaderPresence, QuorumConfig, QuorumCoordinator, QuorumPeer,
    ReplState, ReplicatedLog,
};
use crate::lane::{Event, Ticket};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, LogCursor, MAX_FETCH_LOG_BYTES,
    MAX_FETCH_LOG_ENTRIES, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId,
    ReplicaId, ReplicateReply, ReplicatedBatch, encode_shard_route,
};
use contracts::replication::{Ballot, BallotReply, Configuration, Disks};
pub(crate) use learner::Transfer;
pub use learner::{CheckpointRows, PROOF_KEY};
use model::{Error, Result};
use std::collections::BTreeMap;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use volume::journal::approval::ReplicatedRecord;

/// Summary returned by [`ReplicaApplier::catch_up_from`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchupReport {
    pub applied_batches: u64,
    pub applied_entries: u64,
    pub durable_order: u64,
    pub term: AuthorityTerm,
}

/// Deterministic Tier 1 follower applier and `QuorumReplica` RPC handler.
///
/// Can be mounted on both Followers (applying replicated batches from the Primary)
/// and on the Primary (serving `FetchLog` to recovering followers and stepping down
/// if a higher-term `ReplicateBatch` or `ReadFence` arrives).
pub struct ReplicaApplier {
    group: ReplicaGroupId,
    replica: ReplicaId,
    bootstrap: std::collections::BTreeSet<ReplicaId>,
    /// Keeps the approval runtime alive; [`ReplicatedLog`] only holds it weakly.
    runtime: Arc<dyn ApprovalApplyPort>,
    state: Arc<ReplState>,
    log: Arc<ReplicatedLog>,
    contact: AtomicU64,
    presence: OnceLock<Arc<LeaderPresence>>,
    disks: Disks,
}

/// Own the winners until the complete round has been accepted by its caller.
#[derive(Default)]
struct ElectionRound {
    elected: BTreeMap<u32, Arc<QuorumCoordinator>>,
}

impl Drop for ElectionRound {
    fn drop(&mut self) {
        for coord in self.elected.values() {
            coord.step_down(coord.term());
            coord.shutdown();
        }
    }
}

impl ReplicaApplier {
    #[cfg(any(test, feature = "test-diagnostics"))]
    fn trace_apply(&self, term: AuthorityTerm, order: u64, read: bool) -> crate::trace::ApplyProbe {
        crate::trace::ApplyProbe::wait(self.group, self.replica, term, order, read)
    }

    pub fn new(
        group: ReplicaGroupId,
        replica: ReplicaId,
        runtime: Arc<dyn ApprovalApplyPort>,
        state: Arc<ReplState>,
        catchup: Arc<CatchupLog>,
        voters: impl IntoIterator<Item = ReplicaId>,
        disks: Disks,
    ) -> Result<Self> {
        let log = ReplicatedLog::new(group, replica, &runtime, catchup)?;
        let meta = state.ensure_meta(group, replica, AuthorityTerm::ZERO)?;
        runtime.lane().send(Event::Follow)?;
        runtime
            .lane()
            .send(Event::Observe(meta.current_term, meta.voted_for))?;
        if runtime.projected_order() > 0
            && (runtime.projected_order() > log.archive().last_order()
                || state.configuration()?.is_some_and(|c| {
                    c.learners.get(&replica) == Some(&state.member(replica).store)
                }))
        {
            // Repeats are no-ops, and an archived suffix says nothing about the pins.
            runtime.restore_checkpoint()?;
            if log.archive().last_order() < runtime.projected_order() {
                log.archive().anchor(runtime.projected_order())?;
            }
        }
        let applier = Self {
            disks,
            group,
            replica,
            bootstrap: voters.into_iter().collect(),
            runtime,
            state,
            log,
            contact: AtomicU64::new(0),
            presence: OnceLock::new(),
        };
        applier.reopen_committed()?;
        let lane = applier.runtime.lane();
        let last = applier.last_log();
        let applied = applier.applied_order();
        let committed = applier.log.committed_floor()?.min(last.order).max(applied);
        if lane.snapshot().proposed.is_none() {
            lane.send(Event::Recover(
                applied,
                committed,
                (last.order > committed).then_some((
                    Ticket {
                        term: last.term,
                        generation: 0,
                    },
                    last.order,
                )),
            ))?;
        }
        if let Some(active) = applier.state.installed()?
            && let Some(held) = active.disks.get(&replica)
            && held
                .iter()
                .any(|(disk, store)| applier.disks.get(disk) != Some(store))
        {
            return Err(Error::conflict(
                "removing a registered disk requires relocation",
            ));
        }
        Ok(applier)
    }

    fn reopen_committed(&self) -> Result<()> {
        let end = self.log.committed_floor()?.min(self.runtime.last_order());
        if end <= self.applied_order() {
            return Ok(());
        }
        if let Some(active) = self.state.installed()? {
            let joining = if active.learners.contains_key(&self.replica) {
                self.next_configuration(&active)?
                    .filter(|next| next.joint.contains_key(&self.replica))
                    .map(|next| next.order)
            } else {
                (active.joint.contains_key(&self.replica)
                    && !active.voters.contains_key(&self.replica))
                .then_some(active.order)
            };
            if let Some(order) =
                joining.filter(|&order| order > self.applied_order() && order <= end)
            {
                // Isolate the readiness check from earlier projections. A
                // silent holder leaves the join committed and unprojected.
                self.log.commit_through(order - 1)?;
                if let Err(error) = self.log.commit_through(order) {
                    if crate::BodyRefusal::of(&error).is_some()
                        || matches!(error, Error::ResourceExhausted(_))
                    {
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        }
        self.log.commit_through(end)?;
        Ok(())
    }

    /// Share the member's record of its leader with this lane.
    pub fn set_leader_presence(&self, presence: Arc<LeaderPresence>) {
        let _ = self.presence.set(presence);
    }

    fn leader_heard(&self, term: AuthorityTerm, leader: ReplicaId) {
        self.contact.fetch_add(1, Ordering::Release);
        if let Some(presence) = self.presence.get() {
            presence.heard(term, leader);
        }
    }

    fn follow_leader(&self, term: AuthorityTerm, leader: ReplicaId) -> Result<crate::ReplMeta> {
        let lane = self.runtime.lane();
        lane.send(Event::Observe(term, None))?;
        let meta = self.state.bind_leader(term, leader).inspect_err(|e| {
            if !matches!(e, Error::Conflict(_)) {
                let _ = lane.send(Event::Fail);
            }
        })?;
        lane.send(Event::Observe(meta.current_term, meta.voted_for))?;
        Ok(meta)
    }

    fn require_projected(&self) -> Result<()> {
        let committed = self.log.committed_floor()?;
        if self.applied_order() < committed
            && (self.runtime.lane().snapshot().replicating()
                || self.log.commit_through(committed)? < committed)
        {
            return Err(Error::conflict("certified prefix awaits projection"));
        }
        Ok(())
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.group
    }

    pub fn current_term(&self) -> Result<AuthorityTerm> {
        Ok(self.runtime.lane().snapshot().ticket.term)
    }

    /// The visible record prefix. A durable tail remains invisible until certification.
    pub fn applied_order(&self) -> u64 {
        self.runtime.projected_order()
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    /// Raft up-to-date cursor of this replica's last durable entry (creation term, order).
    pub fn last_log(&self) -> LogCursor {
        LogCursor::new(
            AuthorityTerm(self.runtime.last_term()),
            self.runtime.last_order(),
        )
    }

    /// The replicated log this replica applies to and ships from.
    pub fn replicated_log(&self) -> &Arc<ReplicatedLog> {
        &self.log
    }

    /// Durably adopt a strictly higher authority `term` observed from a peer (clearing this
    /// replica's vote for the old term) and depose any attached lower-term coordinator.
    pub fn observe_term(&self, term: AuthorityTerm) -> Result<AuthorityTerm> {
        term.validate()?;
        #[cfg(any(test, feature = "test-diagnostics"))]
        let probe = self.trace_apply(term, 0, false);
        let _guard = self.log.apply_lock.lock();
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _hold = probe.acquired();
        let lane = self.runtime.lane();
        if term > lane.snapshot().ticket.term {
            lane.send(Event::Observe(term, None))?;
        }
        let meta = self.state.advance_term(term).inspect_err(|_| {
            let _ = lane.send(Event::Fail);
        })?;
        self.runtime
            .lane()
            .send(Event::Observe(meta.current_term, meta.voted_for))?;
        Ok(meta.current_term)
    }

    /// Highest order known committed: the local committed floor, or the attached leader's.
    pub fn committed_order(&self) -> u64 {
        let local = self.log.committed_floor().unwrap_or(0);
        self.coordinator_ref()
            .map_or(local, |coord| local.max(coord.committed_order()))
    }

    pub fn repl_state(&self) -> &Arc<ReplState> {
        &self.state
    }

    fn cast_ballot(&self, ballot: Ballot) -> Result<BallotReply> {
        if ballot.group() != self.group {
            return Err(Error::conflict("ballot group mismatch"));
        }
        let preview = matches!(ballot, Ballot::PreVote(..));
        let transfer = matches!(ballot, Ballot::PreVote(_, _, true));
        let (request, config) = match ballot {
            Ballot::Identify(..) => {
                return Ok(BallotReply::Identity(
                    self.state.member(self.replica),
                    self.disks.clone(),
                    self.state.installed()?.is_some(),
                ));
            }
            Ballot::Verify(request, next) => {
                request.validate()?;
                let _guard = self.log.apply_lock.lock();
                let current = self
                    .state
                    .configuration()?
                    .ok_or_else(|| Error::conflict("learner has no configuration"))?;
                current.require_successor(&next)?;
                let member = self.state.member(self.replica);
                let meta = self
                    .state
                    .load_meta()?
                    .ok_or_else(|| Error::conflict("missing learner metadata"))?;
                if current.learners.get(&self.replica) != Some(&member.store)
                    || current.disks.get(&self.replica) != Some(&self.disks)
                    || next.joint.is_empty()
                    || !current.is_voter(request.candidate)
                    || meta.current_term != request.term
                    || meta.leader.is_some_and(|id| id != request.candidate)
                    || self.last_log() != LogCursor::new(request.last_term, request.last_order)
                    || request.last_order != self.applied_order()
                    || request.last_order.checked_add(1) != Some(next.order)
                {
                    return Err(Error::conflict("learner is not caught up with the leader"));
                }
                // Verification may arrive before the first heartbeat.
                self.state.bind_leader(request.term, request.candidate)?;
                self.runtime.require_leadable()?;
                self.require_proof(&current)?;
                return Ok(BallotReply::Verified(
                    member,
                    crate::state::Installed::new(next)?.id(),
                ));
            }
            Ballot::PreVote(request, config, _) | Ballot::Elect(request, config) => {
                (request, config)
            }
            Ballot::Controller(_) => return Err(Error::conflict("expected a storage ballot")),
        };
        request.validate()?;
        if request.group != self.group {
            return Err(Error::InvalidArgument("vote request group mismatch".into()));
        }
        #[cfg(any(test, feature = "test-diagnostics"))]
        let probe = self.trace_apply(request.term, request.last_order, false);
        let _guard = self.log.apply_lock.lock();
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _hold = probe.acquired();
        self.vote_locked(request, &config, preview, transfer)
    }

    pub(crate) fn vote_locked(
        &self,
        request: VoteRequest,
        config: &Configuration,
        preview: bool,
        transfer: bool,
    ) -> Result<BallotReply> {
        let meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::conflict("missing voter metadata"))?;
        if request.term < meta.current_term || (preview && request.term == meta.current_term) {
            return Ok(BallotReply::Vote(VoteReply {
                term: meta.current_term,
                granted: false,
            }));
        }
        config.validate()?;
        if !config.is_voter(self.replica)
            || !config.is_voter(request.candidate)
            || config.store(self.replica) != Some(self.state.member(self.replica).store)
        {
            return Err(Error::conflict("ballot outside voter configuration"));
        }
        if preview {
            if self.applied_order() < self.log.committed_floor()? {
                return Err(Error::conflict("certified prefix awaits projection"));
            }
        } else {
            self.require_projected()?;
        }
        match self.state.configuration()? {
            None => {
                self.check_initial(config)?;
                if !preview {
                    self.state.bootstrap(config)?;
                }
            }
            Some(current) => {
                if current.retired.contains(&request.candidate)
                    || current.store(self.replica) != config.store(self.replica)
                    || current
                        .store(request.candidate)
                        .is_some_and(|id| Some(id) != config.store(request.candidate))
                {
                    return Err(Error::conflict("retired or replaced voter"));
                }
                if current.learners.contains_key(&self.replica) {
                    current.require_successor(config)?;
                    self.require_proof(&current)?;
                }
            }
        }
        let last = self.last_log();
        if preview {
            let held = !transfer
                && self
                    .presence
                    .get()
                    .is_some_and(|heard| heard.refuses(meta.current_term, &request));
            return Ok(BallotReply::Vote(VoteReply {
                term: meta.current_term,
                granted: !held
                    && crate::evaluate_vote_request(
                        meta.current_term,
                        meta.voted_for,
                        last,
                        &request,
                    )
                    .granted,
            }));
        }
        let lane = self.runtime.lane();
        let decision =
            crate::evaluate_vote_request(meta.current_term, meta.voted_for, last, &request);
        let granted = decision.granted
            && (decision.stepped_down || meta.leader.is_none_or(|id| id == request.candidate));
        let vote = if granted {
            decision.voted_for
        } else if decision.stepped_down {
            None
        } else {
            meta.voted_for
        };
        lane.send(Event::Observe(decision.term, vote))?;
        let meta = self
            .state
            .persist_vote(meta, decision.term, vote)
            .inspect_err(|_| {
                let _ = lane.send(Event::Fail);
            })?;
        if granted && request.candidate != self.replica {
            self.contact.fetch_add(1, Ordering::Release);
        }
        self.runtime
            .lane()
            .send(Event::Observe(meta.current_term, meta.voted_for))?;
        Ok(BallotReply::Vote(VoteReply {
            term: meta.current_term,
            granted,
        }))
    }

    pub fn campaign(
        &self,
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
    ) -> Result<Arc<QuorumCoordinator>> {
        Self::campaign_lanes(std::iter::once((0, self, config)), peers, |coords| {
            Ok(coords[&0].clone())
        })
    }

    pub fn campaign_lanes<'a, T>(
        lanes: impl Iterator<Item = (u32, &'a Self, QuorumConfig)>,
        peers: Vec<QuorumPeer>,
        install: impl FnOnce(&BTreeMap<u32, Arc<QuorumCoordinator>>) -> Result<T>,
    ) -> Result<T> {
        use std::time::Instant;
        let start = Instant::now();
        // Pin every named lane before the first ballot, even those a partial
        // campaign never reaches.
        let lanes = lanes
            .map(|(id, lane, config)| {
                let voters = if config.transfer {
                    lane.current_electors()?
                } else {
                    None
                };
                Ok((id, lane, config, voters))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut term = crate::election::campaign_term(
            lanes
                .iter()
                .map(|(_, lane, ..)| lane.runtime.lane().snapshot().ticket.term),
        )?;
        let mut backoff = model::ExponentialBackoff::from_millis(2, 20);
        'round: loop {
            let mut round = ElectionRound::default();
            for (id, lane, config, voters) in &lanes {
                let std::collections::btree_map::Entry::Vacant(slot) = round.elected.entry(*id)
                else {
                    return Err(Error::conflict("duplicate election lane"));
                };
                lane.runtime.require_leadable()?;
                let state = lane.runtime.lane().snapshot();
                if state.restricted || state.replicating() {
                    return Err(Error::conflict("lane unavailable for election"));
                }
                if lanes.len() == 1
                    && backoff.attempt() == 0
                    && let Some((coord, barrier, ticket)) = lane.runtime.lane().resume()
                    && coord.term() >= config.term
                {
                    slot.insert(lane.establish(coord, barrier, ticket)?);
                    continue;
                }
                let mut ballot = config.clone();
                ballot.term = term;
                if let Some(coord) =
                    crate::election::campaign(lane, ballot, peers.clone(), voters.as_ref())?
                {
                    slot.insert(coord);
                    continue;
                }
                drop(round);
                let delay = backoff.next_delay();
                let lost =
                    || Error::conflict(format!("no voter majority for election at term {term}"));
                if !config.transfer || start.elapsed() + delay >= config.rpc_timeout {
                    return Err(lost());
                }
                lane.runtime
                    .lane()
                    .wait_campaign(term, Instant::now() + delay)?;
                if start.elapsed() >= config.rpc_timeout {
                    return Err(lost());
                }
                // A lost preview may leave every durable term unchanged.
                term = term.next()?;
                continue 'round;
            }
            let result = install(&round.elected)?;
            round.elected.clear();
            return Ok(result);
        }
    }

    // An interrupted switch can leave a membership entry behind the next
    // candidate's barrier. A joint entry already needs both voter sets. A
    // final entry keeps them until the decision reaches the apply cursor.
    fn next_configuration(&self, active: &Configuration) -> Result<Option<Configuration>> {
        let mut cursor = self.applied_order().max(active.order);
        let last = self.last_log().order;
        while cursor < last {
            let end = cursor + 1;
            let (_, entry) = self
                .log
                .held_entries(cursor, end)?
                .pop()
                .ok_or_else(|| Error::corruption("missing election suffix"))?;
            cursor = end;
            if entry.shard_id != 0 {
                continue;
            }
            let descriptor =
                volume::journal::approval::Decision::descriptor_bytes(&entry.mutation)?;
            if let Some(raw) = descriptor.strip_prefix(Configuration::KEY) {
                let next = Configuration::decode(raw)?;
                if next.order != cursor {
                    return Err(Error::corruption("membership position mismatch"));
                }
                active.require_successor(&next)?;
                return Ok(Some(next));
            }
        }
        Ok(None)
    }

    pub(crate) fn current_electors(&self) -> Result<Option<Configuration>> {
        let Some(active) = self.state.configuration()? else {
            return Ok(None);
        };
        Ok(Some(
            self.next_configuration(&active)?
                .filter(|next| !next.joint.is_empty())
                .unwrap_or(active),
        ))
    }

    pub(crate) fn electors(
        &self,
        config: &QuorumConfig,
        peers: &[QuorumPeer],
    ) -> Result<Configuration> {
        config.validate_membership(peers)?;
        if config.group != self.group || config.replica != self.replica {
            return Err(Error::conflict("lane identity mismatch"));
        }
        let elector = if let Some(active) = self.current_electors()? {
            active
        } else {
            let mut voters = std::collections::BTreeMap::from([(
                self.replica,
                self.state.member(self.replica).store,
            )]);
            let mut disks = std::collections::BTreeMap::from([(self.replica, self.disks.clone())]);
            for (id, reply) in
                crate::election::ballots(config, peers, Ballot::Identify(self.group, self.replica))?
            {
                if !self.bootstrap.contains(&id) {
                    continue;
                }
                let BallotReply::Identity(member, inventory, _) = reply else {
                    return Err(Error::conflict("missing voter identity"));
                };
                if member.replica != id {
                    return Err(Error::conflict("unexpected voter identity"));
                }
                voters.insert(id, member.store);
                disks.insert(id, inventory);
            }
            let initial = Configuration {
                final_order: Some(0),
                order: 0,
                voters,
                disks,
                retiring: None,
                retired: Default::default(),
                joint: Default::default(),
                learners: Default::default(),
                replaced: Default::default(),
            };
            self.check_initial(&initial)?;
            initial
        };
        if !elector.is_voter(self.replica)
            || elector.store(self.replica) != Some(self.state.member(self.replica).store)
            || elector
                .voters
                .keys()
                .chain(elector.joint.keys())
                .any(|id| *id != self.replica && !peers.iter().any(|p| p.replica == *id))
        {
            return Err(Error::conflict("election does not match the lane voters"));
        }
        Ok(elector)
    }
    fn check_initial(&self, config: &Configuration) -> Result<()> {
        config.validate()?;
        if config.order != 0
            || !config.joint.is_empty()
            || !config.learners.is_empty()
            || config.disks.get(&self.replica) != Some(&self.disks)
            || !config.voters.keys().eq(self.bootstrap.iter())
            || config.store(self.replica) != Some(self.state.member(self.replica).store)
            || self.last_log().order != 0
        {
            return Err(Error::conflict("invalid initial voter set"));
        }
        Ok(())
    }

    pub(crate) fn lead(
        &self,
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
        elected: LogCursor,

        voters: Configuration,
        ticket: Ticket,
    ) -> Result<Arc<QuorumCoordinator>> {
        let (coordinator, barrier, ticket) = {
            let _guard = self.log.apply_lock.lock();
            if self.last_log() != elected {
                return Err(Error::conflict("candidate log changed during election"));
            }
            self.state.bind_leader(config.term, self.replica)?;
            let coordinator = QuorumCoordinator::new(
                config,
                peers,
                self.state.clone(),
                self.log.clone(),
                voters,
                self.presence.get().cloned(),
            )?;
            let ticket = self.runtime.lane().establish(coordinator.clone(), ticket)?;
            let barrier = coordinator.append_control(None)?;
            (coordinator, barrier, ticket)
        };
        self.establish(coordinator, barrier, ticket)
    }

    fn establish(
        &self,
        coordinator: Arc<QuorumCoordinator>,
        barrier: ReplicatedBatch,
        ticket: Ticket,
    ) -> Result<Arc<QuorumCoordinator>> {
        let result = self.confirm_barrier(&coordinator, &barrier);
        if let Err(error) = result {
            self.runtime.lane().retain(ticket, barrier);
            return Err(error);
        }
        self.runtime.lane().send(Event::Barrier(ticket))?;
        Ok(coordinator)
    }

    fn confirm_barrier(
        &self,
        coordinator: &QuorumCoordinator,
        barrier: &ReplicatedBatch,
    ) -> Result<()> {
        let order = barrier.last_order();
        if coordinator.committed_order() < order {
            coordinator.replicate_batch(barrier.clone())?;
        }
        let _guard = self.log.apply_lock.lock();
        if self.current_term()? != coordinator.term() || coordinator.is_stepped_down() {
            return Err(Error::conflict("term changed during election"));
        }
        self.log.commit_through(order)?;
        drop(_guard);
        coordinator.announce_control(barrier.clone(), &coordinator.configuration())?;
        coordinator.publish_configuration()?;
        coordinator.begin_batch()?;
        self.runtime.require_leadable()
    }

    /// Pull only a peer's committed prefix. A probe term is not leader authority.
    pub fn catch_up_from(&self, peer: &dyn QuorumReplica) -> Result<CatchupReport> {
        // The group may drop a body before a learner has proved it. Nothing
        // older can then be proved, so the learner takes a later cut.
        let mut unproved = match self.prove_snapshot() {
            Err(error) if crate::BodyRefusal::of(&error).is_some() => Some(error),
            other => other.map(|()| None)?,
        };
        let mut applied_batches = 0u64;
        let mut applied_entries = 0u64;
        let mut last_term = self.current_term()?;
        let mut cursor = self.log.committed_floor()?;

        'fetch: loop {
            let min_term = self.current_term()?;
            let reply = peer.fetch_log(FetchLogRequest {
                requester_store: self.state.member(self.replica).store.0,
                group: self.group,
                requester: self.replica,
                min_term,
                after_order: cursor,
                max_entries: MAX_FETCH_LOG_ENTRIES as u32,
                max_bytes: MAX_FETCH_LOG_BYTES as u32,
            })?;

            let Some(config) = self.state.installed()? else {
                if self.bootstrap.contains(&self.replica) {
                    return Err(Error::conflict("missing voter configuration"));
                }
                cursor = self.install_snapshot(peer, reply.term)?.order;
                last_term = reply.term;
                continue;
            };
            if !self.follows(&config, peer.replica_id())?
                || config
                    .store(peer.replica_id())
                    .is_some_and(|id| id.0 != reply.source_store)
            {
                return Err(Error::conflict("unexpected catch-up source"));
            }
            if reply.term < min_term {
                return Err(Error::Conflict(
                    format!(
                        "FetchLog peer term {} precedes local term {min_term}",
                        reply.term
                    )
                    .into(),
                ));
            }
            if reply.term > min_term {
                last_term = self.observe_term(reply.term)?;
            }
            if let Some(error) = unproved.take() {
                if reply.leader_commit <= cursor {
                    return Err(error);
                }
                cursor = self.install_snapshot(peer, reply.term)?.order;
                continue;
            }
            if reply.is_cursor_pruned(cursor) {
                cursor = self.install_snapshot(peer, reply.term)?.order;
                continue;
            }
            if cursor >= reply.leader_commit {
                break;
            }
            if reply.batches.is_empty() {
                return Err(Error::conflict("missing committed catch-up entries"));
            }

            for batch in reply.batches {
                if cursor >= reply.leader_commit {
                    break;
                }
                if batch.prev_order != cursor {
                    return Err(Error::Conflict("noncontiguous peer catch-up".into()));
                }
                if batch.last_order() > reply.leader_commit.min(batch.leader_commit) {
                    return Err(Error::Conflict("peer supplied uncommitted suffix".into()));
                }
                let entry_count = batch.entries.len() as u64;
                let before = self.log.committed_floor()?;
                let applied = match self.apply_batch(&batch, Some(reply.term)) {
                    Err(error)
                        if crate::BodyRefusal::of(&error).is_some()
                            && batch.last_order() < reply.leader_commit =>
                    {
                        unproved = Some(error);
                        continue 'fetch;
                    }
                    applied => applied?,
                };
                match applied {
                    ReplicateReply::Accepted {
                        term,
                        durable_order,
                    } => {
                        last_term = term;
                        cursor = durable_order;
                        if durable_order > before {
                            applied_batches += 1;
                            applied_entries += entry_count;
                        }
                    }
                    ReplicateReply::StaleTerm { current_term } => {
                        return Err(Error::Conflict(
                            format!("catch-up batch rejected by higher local term {current_term}")
                                .into(),
                        ));
                    }
                    ReplicateReply::LogGap { .. } => {
                        return Err(Error::Conflict(
                            "peer catch-up lost its committed predecessor".into(),
                        ));
                    }
                }
            }
            if cursor >= reply.leader_commit {
                break;
            }
            if !reply.has_more {
                return Err(Error::conflict("incomplete committed catch-up range"));
            }
        }

        let _guard = self.log.apply_lock.lock();
        if self.current_term()? != last_term {
            return Err(Error::conflict("term changed during catch-up"));
        }
        self.log.commit_through(cursor)?;
        self.require_projected()?;
        self.confirm_projection(last_term, cursor)?;
        Ok(CatchupReport {
            applied_batches,
            applied_entries,
            durable_order: self.runtime.last_order(),
            term: last_term,
        })
    }

    // A member that missed a replacement knows the newcomer only as the leader
    // it follows.
    fn follows(&self, config: &Configuration, peer: ReplicaId) -> Result<bool> {
        Ok(config.is_voter(peer)
            || self
                .state
                .load_meta()?
                .is_some_and(|meta| meta.leader == Some(peer)))
    }

    fn participants(&self, current: &crate::state::Installed, sender: ReplicaId) -> Result<()> {
        if current.store(self.replica) != Some(self.state.member(self.replica).store)
            || (!current.is_voter(sender) && !current.learners.contains_key(&sender))
        {
            return Err(Error::conflict("unknown or retired replication member"));
        }
        Ok(())
    }

    fn coordinator_ref(&self) -> Option<Arc<QuorumCoordinator>> {
        self.runtime.lane().elected()
    }

    /// A follower needs live evidence that it has projected a decision from this term.
    pub fn expire_confirmation(&self) {
        let _ = self
            .runtime
            .lane()
            .send(Event::Confirm(AuthorityTerm::ZERO));
    }
    pub fn election_contact(&self) -> u64 {
        self.contact.load(Ordering::Acquire)
    }
    pub fn confirmed_leader(&self) -> Option<ReplicaId> {
        let meta = self.state.load_meta().ok()??;
        (meta.current_term == self.confirmed_term())
            .then_some(meta.leader)
            .flatten()
    }
    pub fn confirmed_term(&self) -> AuthorityTerm {
        self.runtime.lane().snapshot().confirmed
    }

    fn confirm_projection(&self, term: AuthorityTerm, through: u64) -> Result<()> {
        if !self.state.configuration()?.is_some_and(|cfg| {
            cfg.is_voter(self.replica)
                && cfg.store(self.replica) == Some(self.state.member(self.replica).store)
        }) {
            let _ = self
                .runtime
                .lane()
                .send(Event::Confirm(AuthorityTerm::ZERO));
            return Ok(());
        }
        if through > 0
            && self.confirmed_term() != term
            && self.applied_order() >= through
            && self.log.term_at(through)? == Some(term)
        {
            self.runtime.lane().send(Event::Confirm(term))?;
        }
        Ok(())
    }

    /// Raft `AppendEntries`: accept `batch` only where this log matches the leader at
    /// `(prev_order, prev_term)`, replacing a conflicting uncommitted suffix.
    fn apply_batch(
        &self,
        batch: &ReplicatedBatch,
        authority_term: Option<AuthorityTerm>,
    ) -> Result<ReplicateReply> {
        batch.validate()?;
        // Each retry reacquires apply_lock and checks the term, predecessor and
        // overlap again. Fences and elections can proceed during the wait.
        self.runtime
            .with_append_room(|| self.try_apply_batch(batch, authority_term))
    }

    fn try_apply_batch(
        &self,
        batch: &ReplicatedBatch,
        authority_term: Option<AuthorityTerm>,
    ) -> Result<ReplicateReply> {
        if batch.group != self.group {
            return Err(Error::InvalidArgument(
                "replicated batch group mismatch".into(),
            ));
        }
        let rpc_term = authority_term.unwrap_or(batch.term);
        if rpc_term < batch.entry_term {
            return Err(Error::InvalidArgument(
                "authority term precedes replicated batch term".into(),
            ));
        }

        #[cfg(any(test, feature = "test-diagnostics"))]
        let probe = self.trace_apply(rpc_term, batch.last_order(), false);
        let mut leader_match = self.log.apply_lock.lock();
        let (mut meta, mut current) = self.state.authority()?;
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _hold = probe.acquired();

        if rpc_term < meta.current_term {
            return Ok(ReplicateReply::StaleTerm {
                current_term: meta.current_term,
            });
        }
        if self.applied_order() < self.log.committed_floor()? {
            self.require_projected()?;
            (meta, current) = self.state.authority()?;
        }
        let active = &current.config;
        // Its own vote in this term admits a candidate this configuration does
        // not name yet. The entry that names it arrives with the appends.
        let chosen = rpc_term == meta.current_term && meta.voted_for == Some(batch.leader);
        if authority_term.is_none() && !chosen {
            self.participants(&current, batch.leader)?;
            if !active.is_voter(batch.leader)
                && !self
                    .next_configuration(active)?
                    .is_some_and(|c| c.is_voter(batch.leader))
            {
                return Err(Error::conflict("append sender is not a voter"));
            }
        }
        // Fetch transfers a committed prefix and gives its source no authority.
        if authority_term.is_none()
            && (rpc_term != meta.current_term || meta.leader != Some(batch.leader))
        {
            meta = self.follow_leader(rpc_term, batch.leader)?;
        }
        if authority_term.is_none() {
            self.leader_heard(meta.current_term, batch.leader);
        }
        if self.runtime.lane().snapshot().replicating() {
            return Err(Error::conflict("local publication in progress; retry"));
        }
        let gap = |cursor: LogCursor| ReplicateReply::LogGap {
            term: meta.current_term,
            last_durable_order: cursor.order,
            last_durable_term: cursor.term,
        };

        // Match the predecessor, including the exact committed boundary. Older committed
        // predecessors may already be pruned; their overlapping entries are compared below.
        let local = self.log.last_log()?;
        if batch.prev_order > local.order {
            self.expire_confirmation();
            return Ok(gap(local));
        }
        let floor = self.log.committed_floor()?;
        if batch.prev_order >= floor && batch.prev_order != 0 {
            let held = self
                .log
                .term_at(batch.prev_order)?
                .ok_or_else(|| Error::Corruption("held replicated entry has no term".into()))?;
            if held != batch.prev_term {
                if batch.prev_order == floor {
                    return Err(Error::Corruption(
                        "replicated predecessor conflicts with committed boundary".into(),
                    ));
                }
                self.log
                    .truncate_locked(batch.prev_order - 1, &mut leader_match)?;
                return Ok(gap(self.log.last_log()?));
            }
        }

        if batch.entries.is_empty() && batch.prev_order <= self.applied_order() {
            self.confirm_projection(meta.current_term, batch.prev_order)?;
            return Ok(ReplicateReply::Accepted {
                term: meta.current_term,
                durable_order: batch.prev_order,
            });
        }

        // Entries this replica already holds are verified against what it actually holds: a
        // different creation term marks a deposed suffix to replace; the same term with
        // different content can never happen and is corruption.
        let mut matched = 0usize;
        let overlap_through = local.order.min(batch.last_order());
        if overlap_through > batch.prev_order {
            for (held_term, held) in self.log.held_entries(batch.prev_order, overlap_through)? {
                if held_term != batch.entry_term {
                    if held.order <= floor {
                        return Err(Error::Corruption(
                            "replicated batch conflicts with a committed log entry".into(),
                        ));
                    }
                    self.log
                        .truncate_locked(held.order - 1, &mut leader_match)?;
                    break;
                }
                if held != batch.entries[matched] {
                    return Err(Error::Corruption(
                        "replicated entry differs from the held entry of the same term".into(),
                    ));
                }
                matched += 1;
            }
        }

        // Commit what the leader committed and this log now provably shares, so checkpointing
        // can free journal space before the append.
        let prefix = batch.prev_order + matched as u64;
        let pre_commit = batch.leader_commit.min(prefix);
        self.log.commit_through(pre_commit)?;

        // A learner takes over the outgoing disks. Pin new bodies through
        // the append, including a retransmission of an uncommitted suffix.
        if pre_commit > floor {
            current = self
                .state
                .installed()?
                .ok_or_else(|| Error::conflict("missing projected membership"))?;
        }
        let active = &current.config;
        self.require_proof(active)?;
        let proof = if !active.voters.contains_key(&self.replica)
            && batch.last_order() > floor.max(pre_commit)
        {
            let proposed;
            let under = if active.learners.contains_key(&self.replica) {
                proposed = active.joint_configuration()?;
                &proposed
            } else {
                active.as_ref()
            };
            let start = batch
                .entries
                .partition_point(|entry| entry.order <= floor.max(pre_commit));
            let before = (
                self.state.load_meta()?,
                self.log.last_log()?,
                self.applied_order(),
            );
            drop(leader_match);
            let proof = self.runtime.verify_bodies(under, &batch.entries[start..])?;
            leader_match = self.log.apply_lock.lock();
            if before
                != (
                    self.state.load_meta()?,
                    self.log.last_log()?,
                    self.applied_order(),
                )
                || self
                    .state
                    .installed()?
                    .is_none_or(|now| now.id() != current.id())
            {
                return Err(Error::conflict(
                    "learner advanced during verification; retry",
                ));
            }
            proof.validate()?;
            Some(proof)
        } else {
            None
        };
        let wrapped_mutations: Vec<Option<Vec<u8>>> = batch.entries[matched..]
            .iter()
            .map(|entry| {
                (entry.shard_id > 0).then(|| encode_shard_route(entry.shard_id, &entry.mutation))
            })
            .collect();
        let records: Vec<ReplicatedRecord<'_>> = batch.entries[matched..]
            .iter()
            .zip(wrapped_mutations.iter())
            .map(|(entry, wrapped)| ReplicatedRecord {
                order: entry.order,
                epoch: entry.epoch,
                term: batch.entry_term.get(),
                origin_incarnation: entry.origin_incarnation,
                origin_sequence: entry.origin_sequence,
                mutation: wrapped.as_deref().unwrap_or(&entry.mutation),
                payload: entry.payload.as_ref(),
            })
            .collect();
        if !records.is_empty() && self.runtime.append_replicated_batch(&records)? != records.len() {
            return Err(Error::OutcomeUnknown(
                "incomplete follower record append".into(),
            ));
        }

        if let Some(held) = proof {
            held.validate()?;
        }
        let matched_through = batch.last_order();
        if authority_term.is_none() {
            leader_match.record(meta.current_term, batch.leader, matched_through);
        }
        let post_commit = batch.leader_commit.min(matched_through);
        if post_commit > pre_commit {
            self.log.commit_through(post_commit)?;
        }
        if authority_term.is_none() && post_commit == batch.leader_commit {
            self.confirm_projection(meta.current_term, post_commit)?;
        }
        self.runtime.notify_checkpoint_if_needed();

        Ok(ReplicateReply::Accepted {
            term: meta.current_term,
            durable_order: matched_through,
        })
    }
}

impl QuorumReplica for ReplicaApplier {
    fn replica_id(&self) -> ReplicaId {
        self.replica_id()
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.apply_batch(batch, None)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        if request.group != self.group {
            return Err(Error::InvalidArgument("ReadFence group mismatch".into()));
        }
        #[cfg(any(test, feature = "test-diagnostics"))]
        let probe = self.trace_apply(request.term, request.read_order, true);
        let leader_match = self.log.apply_lock.lock();
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _hold = probe.acquired();
        self.require_projected()?;
        let (mut meta, current) = self.state.authority()?;
        if request.term < meta.current_term {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: meta.current_term,
            });
        }
        self.participants(&current, request.leader)?;
        let active = &current.config;
        if !active.is_voter(request.leader) || !active.is_voter(self.replica) {
            return Err(Error::conflict("read fence sender is not a voter"));
        }
        if request.term > meta.current_term || meta.leader.is_none() {
            meta = self.follow_leader(request.term, request.leader)?;
        }
        if meta.leader.is_some_and(|leader| leader != request.leader) {
            return Err(Error::conflict("fence sender does not lead this term"));
        }
        self.leader_heard(meta.current_term, request.leader);
        if !self.runtime.lane().snapshot().replicating()
            && let Some(through) =
                leader_match.through(meta.current_term, request.leader, request.read_order)
        {
            self.log.commit_through(through)?;
        }
        self.require_projected()?;
        let last = self.last_log();
        Ok(ReadFenceReply::Confirmed {
            term: meta.current_term,
            durable_order: last.order,
            durable_term: last.term,
        })
    }

    fn ballot(&self, ballot: Ballot) -> Result<BallotReply> {
        self.cast_ballot(ballot)
    }

    fn checkpoint_page(
        &self,
        request: contracts::replication::CheckpointRequest,
    ) -> Result<contracts::replication::CheckpointPage> {
        self.transfer(request)
    }
    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        request.validate()?;
        if request.group != self.group() {
            return Err(Error::InvalidArgument("FetchLog group mismatch".into()));
        }
        let meta = self
            .repl_state()
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        if request.min_term > meta.current_term {
            return Err(Error::Conflict(
                format!(
                    "FetchLog min_term {} exceeds local current_term {}",
                    request.min_term, meta.current_term
                )
                .into(),
            ));
        }
        let config = self
            .state
            .configuration()?
            .ok_or_else(|| Error::conflict("no active voter configuration"))?;
        if config.store(request.requester).map(|s| s.0) != Some(request.requester_store)
            || config.store(self.replica) != Some(self.state.member(self.replica).store)
        {
            return Err(Error::conflict("unknown fetch participant"));
        }
        // Only a leader push can ship speculative entries. The archive contains commits only.
        let archive = self.replicated_log().archive();
        // A learner never replays from the start: it asks at zero for the term,
        // then takes a checkpoint, however far the log has been pruned.
        let from_start =
            request.after_order == 0 && config.learners.contains_key(&request.requester);
        let slice = archive.fetch(
            if from_start
                || request.after_order.saturating_add(1) < archive.earliest_retained_order()
            {
                archive.last_order()
            } else {
                request.after_order
            },
            request.max_entries as usize,
            request.max_bytes as usize,
        )?;
        Ok(FetchLogReply {
            source_store: self.state.member(self.replica).store.0,
            term: meta.current_term,
            leader_commit: archive.last_order(),
            earliest_retained_order: slice
                .earliest_retained_order
                .max(archive.earliest_retained_order()),
            batches: slice.batches,
            has_more: slice.has_more,
        })
    }
}
