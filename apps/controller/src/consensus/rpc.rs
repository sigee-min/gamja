use super::{
    ConsensusEngine,
    types::{ConsensusRole, random_election_timeout},
};
use contracts::{
    controller::{ConsensusHeartbeat, ConsensusHeartbeatReply, VoteReply, VoteRequest},
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, LogCursor, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
};
use model::{Error, Result};
use replication::evaluate_vote_request;
use std::{sync::Arc, time::Instant};

impl ConsensusEngine {
    // -----------------------------------------------------------------------
    // Consensus RPC Handlers (invoked by `/v1/ctrl/consensus/{vote,heartbeat}`)
    // -----------------------------------------------------------------------

    pub fn handle_vote(&self, req: VoteRequest) -> Result<VoteReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("vote request group mismatch".into()));
        }
        let mut st = self.state.lock();
        let meta = self.store.raft_meta();
        let (my_last_order, my_last_term) = self.store.last_log_cursor();
        let decision = evaluate_vote_request(
            AuthorityTerm(meta.current_term),
            meta.voted_for,
            LogCursor::new(my_last_term, my_last_order),
            &req,
        );

        if decision.persist_required {
            match self
                .store
                .persist_term_and_vote(decision.term.0, decision.voted_for)
            {
                Ok(updated) => {
                    st.current_term = updated.current_term;
                    if decision.stepped_down {
                        st.role = ConsensusRole::Follower;
                        st.leader_id = None;
                        st.leader_addr = None;
                    }
                    if decision.granted {
                        st.election_deadline =
                            Instant::now() + random_election_timeout(&self.config);
                    }
                }
                Err(err) => {
                    self.demote_locked(st, None, None);
                    return Err(err);
                }
            }
        } else if decision.granted {
            st.election_deadline = Instant::now() + random_election_timeout(&self.config);
        }

        Ok(VoteReply {
            term: decision.term,
            granted: decision.granted,
        })
    }

    pub fn handle_heartbeat(&self, req: ConsensusHeartbeat) -> Result<ConsensusHeartbeatReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("heartbeat group mismatch".into()));
        }

        let current_term = {
            let mut st = self.state.lock();
            let mut meta = self.store.raft_meta();
            if req.term.0 < meta.current_term {
                let (durable_order, durable_term) = self.store.last_log_cursor();
                return Ok(ConsensusHeartbeatReply {
                    term: AuthorityTerm(meta.current_term),
                    durable_order,
                    durable_term,
                });
            }
            if req.term.0 > meta.current_term {
                match self.store.persist_term_and_vote(req.term.0, None) {
                    Ok(updated) => meta = updated,
                    Err(err) => {
                        self.demote_locked(st, None, None);
                        return Err(err);
                    }
                }
            }
            st.current_term = meta.current_term;
            st.role = ConsensusRole::Follower;
            st.leader_id = Some(req.leader);
            st.leader_addr = Some(Arc::from(req.leader_addr.as_str()));
            st.last_leader_contact_ms = self.lease_now_ms();
            st.election_deadline = Instant::now() + random_election_timeout(&self.config);
            meta.current_term
        };

        let applied = self
            .store
            .commit_matching(req.leader_commit, req.leader_commit_term)?;
        if !applied.is_empty() {
            let meta = self.store.raft_meta();
            let _ = self.revision_tx.send(meta.revision);
            if self.store.get_ca_root()?.is_some() {
                self.state.lock().ca_initialized = true;
            }
        }

        let (durable_order, durable_term) = self.store.last_log_cursor();
        Ok(ConsensusHeartbeatReply {
            term: AuthorityTerm(current_term),
            durable_order,
            durable_term,
        })
    }
}

/// Mount `ConsensusEngine` directly onto `:7443`'s `/v1/repl/quorum/*` routes (`PeerRole::Controller` only).
impl QuorumReplica for ConsensusEngine {
    fn owner(&self, replica: ReplicaId) -> Option<&str> {
        self.peers
            .iter()
            .find(|p| p.replica_id == replica)
            .map(|p| p.node_id.as_str())
    }
    fn replica_id(&self) -> ReplicaId {
        self.config.replica_id
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        let reply = self.store.handle_replicate_batch(batch)?;
        if let ReplicateReply::Accepted { term, .. } = reply {
            let now = Instant::now();
            let lease_now_ms = self.lease_now_ms();
            let leader_addr = self
                .peers
                .iter()
                .find(|p| p.replica_id == batch.leader)
                .map(|p| Arc::from(p.addr.as_str()));
            let mut st = self.state.lock();
            if term.0 >= st.current_term {
                st.current_term = term.0;
                st.role = ConsensusRole::Follower;
                st.leader_id = Some(batch.leader);
                if leader_addr.is_some() {
                    st.leader_addr = leader_addr;
                }
                st.last_leader_contact_ms = lease_now_ms;
                st.election_deadline = now + random_election_timeout(&self.config);
            }
            let meta = self.store.raft_meta();
            let _ = self.revision_tx.send(meta.revision);
            if self.store.get_ca_root()?.is_some() {
                st.ca_initialized = true;
            }
        }
        Ok(reply)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        if request.group != self.config.group_id {
            return Err(Error::InvalidArgument("ReadFence group mismatch".into()));
        }
        let meta = self.store.raft_meta();
        if request.term.0 < meta.current_term {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: AuthorityTerm(meta.current_term),
            });
        }
        let (durable_order, durable_term) = self.store.last_log_cursor();
        Ok(ReadFenceReply::Confirmed {
            term: AuthorityTerm(meta.current_term),
            durable_order,
            durable_term,
        })
    }

    fn ballot(
        &self,
        request: contracts::replication::Ballot,
    ) -> Result<contracts::replication::BallotReply> {
        let contracts::replication::Ballot::Controller(vote) = request else {
            return Err(Error::conflict("expected a controller ballot"));
        };
        self.handle_vote(vote)
            .map(contracts::replication::BallotReply::Vote)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.store.handle_fetch_log(request)
    }
}
