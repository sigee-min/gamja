use super::{
    ConsensusEngine, ConsensusRole, ProposeError, election::HEARTBEAT_ROUND_TIMEOUT,
    exec::LinearizableReadPermit,
};
use contracts::{
    controller::{ReadIndexReply, ReadIndexRequest},
    replication::{AuthorityTerm, ReplicaId},
};
use parking_lot::Mutex;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Read semantics for the existing immutable controller snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadConsistency {
    /// A new Raft quorum confirmation must follow the arrival of this read.
    Linearizable,
    /// Bounded staleness is acceptable (discovery and routing only).
    Lease,
}

/// Leader identity at the read gate; sharing the cached address avoids allocating on lease reads.
pub type ReadLeader = (AuthorityTerm, ReplicaId, Arc<str>);
type ReadResult<T> = Result<T, ProposeError>;
type ReadBatch = Arc<Mutex<Option<ReadResult<ReadIndexReply>>>>;

/// At most one pending cohort while a heartbeat round is in flight. The round
/// leader seals the cohort before capturing the commit index; later arrivals
/// cannot consume its result, even when their requested index would be equal.
#[derive(Default)]
pub(super) struct PendingReads(Mutex<Option<ReadBatch>>);

#[cfg(test)]
impl PendingReads {
    pub(super) fn waiting_count(&self) -> usize {
        self.0
            .lock()
            .as_ref()
            .map_or(0, |batch| Arc::strong_count(batch) - 1)
    }
}

impl ConsensusEngine {
    pub fn require_read(&self, consistency: ReadConsistency) -> ReadResult<ReadLeader> {
        match consistency {
            ReadConsistency::Lease => self.require_lease_read(),
            ReadConsistency::Linearizable => self.require_linearizable_read(),
        }
    }

    /// Async read gate used by async HTTP handlers: lease reads run inline without touching
    /// Tokio's blocking pool, while linearizable reads check the canonical admission bound
    /// before enqueueing a blocking wait.
    pub(crate) async fn require_read_async(
        self: &Arc<Self>,
        consistency: ReadConsistency,
    ) -> ReadResult<ReadLeader> {
        match consistency {
            ReadConsistency::Lease => self.require_lease_read(),
            ReadConsistency::Linearizable => {
                let permit = self.executor.try_acquire_linearizable_read()?;
                let engine = Arc::clone(self);
                tokio::task::spawn_blocking(move || {
                    engine.require_linearizable_read_admitted(permit)
                })
                .await
                .map_err(|_| ProposeError::NoQuorum("controller read worker failed".into()))?
            }
        }
    }

    fn read_budget(&self) -> Duration {
        // The controller transport does not carry an external absolute deadline.
        // Use the existing maximum election window as a bounded server-side budget.
        Duration::from_millis(self.config.election_timeout_max_ms)
    }

    fn require_linearizable_read(&self) -> ReadResult<ReadLeader> {
        let permit = self.executor.try_acquire_linearizable_read()?;
        self.require_linearizable_read_admitted(permit)
    }

    fn require_linearizable_read_admitted(
        &self,
        _permit: LinearizableReadPermit,
    ) -> ReadResult<ReadLeader> {
        let deadline = Instant::now() + self.read_budget();
        let (role, leader_id) = {
            let st = self.state.lock();
            (st.role, st.leader_id)
        };
        let leader = match role {
            ConsensusRole::Leader => self.config.replica_id,
            ConsensusRole::Follower => leader_id.ok_or_else(|| {
                ProposeError::NoQuorum("controller follower has no known leader".into())
            })?,
            ConsensusRole::Candidate => {
                return Err(ProposeError::NoQuorum(
                    "controller leader election in progress".into(),
                ));
            }
        };

        let reply = if role == ConsensusRole::Leader {
            self.leader_read_index(deadline)?
        } else {
            let timeout = deadline.saturating_duration_since(Instant::now());
            let req = ReadIndexRequest {
                group: self.config.group_id,
                timeout_ms: timeout.as_millis() as u64,
            };
            self.dispatcher
                .request_read_index(leader, &req, timeout)
                .map_err(|_| {
                    self.read_unavailable(leader, "known leader could not confirm ReadIndex")
                })?
        };

        if reply.term == AuthorityTerm::ZERO || (!self.peers.is_empty() && reply.read_index == 0) {
            return Err(ProposeError::NoQuorum("invalid ReadIndex reply".into()));
        }

        // applied_order comes from ArcSwap, not the durable log tail or revision
        // notification (Noop can advance the applied cursor without a revision).
        loop {
            let st = self.state.lock();
            if st.current_term > reply.term.0 || st.leader_id != Some(leader) {
                drop(st);
                return Err(
                    self.read_unavailable(leader, "controller leader changed during ReadIndex")
                );
            }
            let meta = self.store.raft_meta();
            if st.current_term == reply.term.0
                && meta.current_term == reply.term.0
                && meta.applied_order >= reply.read_index
                && let Some(addr) = &st.leader_addr
                && Instant::now() < deadline
            {
                return Ok((reply.term, leader, Arc::clone(addr)));
            }
            drop(st);
            self.wait_read_progress(deadline)?;
        }
    }

    /// This handler never forwards recursively: a follower must redirect the requesting peer.
    #[cfg(test)]
    pub(crate) fn handle_read_index(&self, req: ReadIndexRequest) -> ReadResult<ReadIndexReply> {
        self.validate_read_index_request(&req)?;
        let permit = self.executor.try_acquire_linearizable_read()?;
        self.handle_read_index_admitted(req, permit)
    }

    /// Async entry point for `/v1/ctrl/consensus/read-index`: validates the request and
    /// checks the linearizable-read admission bound before occupying a blocking worker.
    pub(crate) async fn handle_read_index_async(
        self: &Arc<Self>,
        req: ReadIndexRequest,
    ) -> ReadResult<ReadIndexReply> {
        self.validate_read_index_request(&req)?;
        let permit = self.executor.try_acquire_linearizable_read()?;
        let engine = Arc::clone(self);
        tokio::task::spawn_blocking(move || engine.handle_read_index_admitted(req, permit))
            .await
            .map_err(|_| ProposeError::NoQuorum("consensus ReadIndex worker failed".into()))?
    }

    fn validate_read_index_request(&self, req: &ReadIndexRequest) -> ReadResult<()> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(model::Error::InvalidArgument("ReadIndex group mismatch".into()).into());
        }
        Ok(())
    }

    fn handle_read_index_admitted(
        &self,
        req: ReadIndexRequest,
        _permit: LinearizableReadPermit,
    ) -> ReadResult<ReadIndexReply> {
        let budget = self
            .read_budget()
            .min(Duration::from_millis(req.timeout_ms));
        self.leader_read_index(Instant::now() + budget)
    }

    fn read_unavailable(&self, attempted: ReplicaId, message: &str) -> ProposeError {
        let redirect = self.leader_redirect(message);
        if redirect.leader_id.is_some_and(|id| id != attempted) {
            ProposeError::NotLeader(redirect)
        } else {
            ProposeError::NoQuorum(message.into())
        }
    }

    fn wait_read_progress(&self, deadline: Instant) -> ReadResult<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || self.shutdown_signal.is_stopped() {
            return Err(read_deadline());
        }
        // Wait without holding the state, store, or round locks.
        let _ = self
            .shutdown_signal
            .wait_timeout(remaining.min(Duration::from_millis(5)));
        Ok(())
    }

    fn leader_read_index(&self, deadline: Instant) -> ReadResult<ReadIndexReply> {
        loop {
            if Instant::now() >= deadline || self.shutdown_signal.is_stopped() {
                return Err(read_deadline());
            }
            let st = self.state.lock();
            if st.role != ConsensusRole::Leader {
                drop(st);
                return Err(ProposeError::NotLeader(
                    self.leader_redirect("ReadIndex requires the current leader"),
                ));
            }
            if st.barrier_committed_term == Some(st.current_term) {
                break;
            }
            // Do not hold the heartbeat-round lock while the startup Noop is pending.
            drop(st);
            self.wait_read_progress(deadline)?;
        }

        // The fixed single-node quorum has no election or remote confirmation.
        if self.peers.is_empty() {
            let st = self.state.lock();
            let meta = self.store.raft_meta();
            if st.role == ConsensusRole::Leader && st.current_term == meta.current_term {
                return Ok(ReadIndexReply {
                    term: AuthorityTerm(st.current_term),
                    read_index: meta.committed_order,
                });
            }
            drop(st);
            return Err(ProposeError::NotLeader(
                self.leader_redirect("ReadIndex leadership changed"),
            ));
        }

        let batch = {
            let mut pending = self.pending_reads.0.lock();
            Arc::clone(pending.get_or_insert_with(|| Arc::new(Mutex::new(None))))
        };
        let mut result = batch.try_lock_until(deadline).ok_or_else(read_deadline)?;
        if Instant::now() >= deadline {
            return Err(read_deadline());
        }
        if let Some(reply) = result.as_ref() {
            return reply.as_ref().copied().map_err(ProposeError::duplicate);
        }

        let _round = self
            .heartbeat_round
            .try_lock_until(deadline)
            .ok_or_else(read_deadline)?;
        {
            let mut pending = self.pending_reads.0.lock();
            if !pending.as_ref().is_some_and(|p| Arc::ptr_eq(p, &batch)) {
                // A previous batch runner unwound after sealing this cohort.
                return Err(read_deadline());
            }
            pending.take();
        }
        // Every member joined before the commit index is captured. Arrivals
        // from here on join a different cohort; they cannot reuse this result.
        let reply = self.confirm_read_index(deadline);
        *result = Some(reply.as_ref().copied().map_err(ProposeError::duplicate));
        reply
    }

    fn confirm_read_index(&self, deadline: Instant) -> ReadResult<ReadIndexReply> {
        let (term, cursor) = {
            let st = self.state.lock();
            if st.role != ConsensusRole::Leader
                || st.barrier_committed_term != Some(st.current_term)
            {
                drop(st);
                return Err(ProposeError::NotLeader(
                    self.leader_redirect("ReadIndex leadership changed"),
                ));
            }
            let term = AuthorityTerm(st.current_term);
            let cursor = self.store.commit_cursor()?;
            if cursor.1 != term || self.store.raft_meta().current_term != term.0 {
                return Err(ProposeError::NoQuorum(
                    "ReadIndex current-term commit unavailable".into(),
                ));
            }
            (term, cursor)
        };

        if Instant::now() >= deadline {
            return Err(read_deadline());
        }
        if !self.confirm_heartbeat_round(
            term,
            cursor,
            deadline.min(Instant::now() + HEARTBEAT_ROUND_TIMEOUT),
            true,
        ) {
            return Err(self.read_unavailable(
                self.config.replica_id,
                "ReadIndex heartbeat quorum unavailable",
            ));
        }
        Ok(ReadIndexReply {
            term,
            read_index: cursor.0,
        })
    }
    /// Ensure this controller (Leader or healthy Follower) has an active quorum lease
    /// so read-only discovery, topology, partition directories, and `/v1/ctrl/watch-delta`
    /// can be served directly from wait-free `ArcSwap<ControllerReadSnapshot>`.
    fn require_lease_read(&self) -> ReadResult<ReadLeader> {
        if self.peers.is_empty() {
            let term = AuthorityTerm(self.state.lock().current_term);
            return Ok((
                term,
                self.config.replica_id,
                Arc::clone(&self.advertise_addr),
            ));
        }
        let st = self.state.lock();
        match st.role {
            ConsensusRole::Leader => {
                if self.leader_lease_expired(st.last_quorum_ack_ms) {
                    drop(st);
                    self.step_down_quorum_lost();
                    return Err(ProposeError::NoQuorum(
                        "controller leader lost quorum lease".into(),
                    ));
                }
                Ok((
                    AuthorityTerm(st.current_term),
                    self.config.replica_id,
                    Arc::clone(&self.advertise_addr),
                ))
            }
            ConsensusRole::Follower => {
                let lease_window_ms = self.config.election_timeout_max_ms;
                if let (Some(lid), Some(laddr)) = (st.leader_id, st.leader_addr.as_ref())
                    && self.lease_within_window(st.last_leader_contact_ms, lease_window_ms)
                {
                    Ok((AuthorityTerm(st.current_term), lid, Arc::clone(laddr)))
                } else {
                    Err(ProposeError::NoQuorum(
                        "controller follower lacks active leader quorum lease".into(),
                    ))
                }
            }
            ConsensusRole::Candidate => Err(ProposeError::NoQuorum(
                "controller leader election in progress".into(),
            )),
        }
    }
}

fn read_deadline() -> ProposeError {
    ProposeError::NoQuorum("ReadIndex deadline exhausted".into())
}
