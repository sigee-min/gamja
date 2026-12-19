use super::{
    ConsensusEngine,
    peers::{CatchUpTask, LeaderEnvelope, repair_from},
    types::{ConsensusRole, random_election_timeout},
};
use crate::{
    election_timing::{ELECTION_TICK, VOTE_ROUND_TIMEOUT, own_split_vote_retry},
    store::ControllerCommand,
};
use contracts::{
    controller::{ConsensusHeartbeat, VoteRequest},
    replication::AuthorityTerm,
};
use gateway_kit::ShutdownSignal;
use model::Error;
use pki::now_ms;
use replication::{VoteTally, VoteTallyOutcome};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) const HEARTBEAT_ROUND_TIMEOUT: Duration = Duration::from_millis(350);

impl ConsensusEngine {
    // -----------------------------------------------------------------------
    // Background Election & Heartbeat State Machine
    // -----------------------------------------------------------------------

    pub(super) fn background_loop(self: Arc<Self>, signal: &ShutdownSignal) {
        let tick = ELECTION_TICK;
        let heartbeat_period = Duration::from_millis(self.config.heartbeat_interval_ms);
        let mut last_hb_sent = Instant::now() - heartbeat_period;

        while !signal.is_stopped() {
            let (role, election_due, term) = {
                let st = self.state.lock();
                (
                    st.role,
                    Instant::now() >= st.election_deadline,
                    st.current_term,
                )
            };

            match role {
                ConsensusRole::Leader => {
                    if last_hb_sent.elapsed() >= heartbeat_period {
                        last_hb_sent = Instant::now();
                        self.send_leader_heartbeats(AuthorityTerm(term));
                        self.ensure_leader_barrier_and_ca_seed(term);
                    }
                    // Step down if majority hasn't confirmed within election_timeout_min.
                    let lease_expired = {
                        let st = self.state.lock();
                        st.role == ConsensusRole::Leader
                            && self.leader_lease_expired(st.last_quorum_ack_ms)
                    };
                    if lease_expired {
                        self.step_down_quorum_lost();
                    }
                }
                ConsensusRole::Follower | ConsensusRole::Candidate => {
                    if election_due {
                        self.run_election(signal);
                        last_hb_sent = Instant::now() - heartbeat_period;
                    }
                }
            }

            if !signal.wait_interval(tick) {
                break;
            }
        }
    }

    pub(super) fn run_election(&self, signal: &ShutdownSignal) {
        let (vote_req, new_term) = {
            let mut st = self.state.lock();
            let next_term = st.current_term.saturating_add(1);
            let Ok(meta) = self
                .store
                .persist_term_and_vote(next_term, Some(self.config.replica_id))
            else {
                self.demote_locked(st, None, None);
                return;
            };
            st.current_term = meta.current_term;
            st.role = ConsensusRole::Candidate;
            st.leader_id = None;
            st.leader_addr = None;
            let (last_order, last_term) = self.store.last_log_cursor();
            (
                VoteRequest {
                    group: self.config.group_id,
                    term: AuthorityTerm(next_term),
                    candidate: self.config.replica_id,
                    last_order,
                    last_term,
                },
                next_term,
            )
        };

        let total_peers = self.peers.len();
        let deadline = Instant::now() + VOTE_ROUND_TIMEOUT;
        let rx = self.dispatcher.dispatch_vote(vote_req, deadline);

        let mut tally = VoteTally::new(AuthorityTerm(new_term), 1 + total_peers);
        let mut received = 0usize;
        let mut any_responded = false;

        while received < total_peers && !signal.is_stopped() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((_, Ok(reply))) => {
                    received += 1;
                    any_responded = true;
                    match tally.record_reply(reply) {
                        VoteTallyOutcome::Superseded { higher_term } => {
                            if let Err(err) = self.step_down_to_term(higher_term.0, None, None) {
                                model::log::error(
                                    "gamja-controller",
                                    "failed to persist higher term on vote reply",
                                    &[
                                        model::log::Field::u64("term", higher_term.0),
                                        model::log::Field::display("error", &err),
                                    ],
                                );
                            }
                            break;
                        }
                        VoteTallyOutcome::Won { .. } => {
                            self.promote_to_leader(new_term);
                            break;
                        }
                        VoteTallyOutcome::Pending { .. } => {}
                    }
                }
                Ok((_, Err(_))) => {
                    received += 1;
                }
                Err(_) => break,
            }
        }

        self.arm_after_vote_round(new_term, any_responded);
    }

    /// The single election-deadline decision after a vote round (#901).
    ///
    /// A leader (this node or a heard one) or a vote granted to another candidate already armed
    /// a full randomized timeout at that event, so it is left alone. Otherwise no leader is
    /// known: if a live peer answered the round, or this candidate was stepped down to a higher
    /// term (by a vote reply or a rejected higher-term RequestVote), the rank-ordered
    /// `own_split_vote_retry` bounds the next round so it cannot split again; only a round no
    /// peer answered waits a full randomized election timeout.
    fn arm_after_vote_round(&self, new_term: u64, any_responded: bool) {
        let mut st = self.state.lock();
        if st.role == ConsensusRole::Leader || st.leader_id.is_some() {
            return;
        }
        let me = self.config.replica_id;
        if self
            .store
            .raft_meta()
            .voted_for
            .is_some_and(|voted| voted != me)
        {
            return;
        }
        let retry = if any_responded || st.current_term > new_term {
            own_split_vote_retry(&self.config)
        } else {
            random_election_timeout(&self.config)
        };
        st.election_deadline = Instant::now() + retry;
    }

    pub(super) fn promote_to_leader(&self, term: u64) {
        {
            let mut st = self.state.lock();
            if st.role != ConsensusRole::Candidate || st.current_term != term {
                return;
            }
            let now_ms = self.lease_now_ms();
            st.role = ConsensusRole::Leader;
            st.leader_id = Some(self.config.replica_id);
            st.leader_addr = Some(Arc::clone(&self.advertise_addr));
            st.last_quorum_ack_ms = now_ms;
            st.last_leader_contact_ms = now_ms;
            st.barrier_committed_term = None;
        }
        // Start leader_grace_window (2 * heartbeat_interval) before running any failover checks.
        self.ephemeral.on_become_leader(now_ms());
        // Immediately announce leadership and commit a Noop barrier + CA seed if needed.
        self.send_leader_heartbeats(AuthorityTerm(term));
        self.ensure_leader_barrier_and_ca_seed(term);
    }

    pub(super) fn ensure_leader_barrier_and_ca_seed(&self, term: u64) {
        let (needs_barrier, needs_ca) = {
            let st = self.state.lock();
            if st.role != ConsensusRole::Leader || st.current_term != term {
                return;
            }
            (st.barrier_committed_term != Some(term), !st.ca_initialized)
        };
        if !needs_barrier && !needs_ca {
            return;
        }

        if needs_barrier {
            match self.propose(ControllerCommand::Noop {}) {
                Ok(_) => {
                    let mut st = self.state.lock();
                    if st.role == ConsensusRole::Leader && st.current_term == term {
                        st.barrier_committed_term = Some(term);
                    }
                }
                Err(err) => {
                    model::log::warn(
                        "gamja-controller",
                        "leader noop barrier proposal failed; barrier remains uncommitted",
                        &[
                            model::log::Field::u64("term", term),
                            model::log::Field::display("error", &Error::from(err)),
                        ],
                    );
                    return;
                }
            }
        }

        if needs_ca && let Err(err) = self.ensure_ca_seed_committed() {
            model::log::warn(
                "gamja-controller",
                "leader ca-seed commit failed; will retry while leader",
                &[
                    model::log::Field::u64("term", term),
                    model::log::Field::display("error", &err),
                ],
            );
        }
    }

    pub(super) fn send_leader_heartbeats(&self, term: AuthorityTerm) {
        let _round = self.heartbeat_round.lock();
        let (leader_commit, leader_commit_term) = match self.store.commit_cursor() {
            Ok(cursor) => cursor,
            Err(err) => {
                model::log::error(
                    "gamja-controller",
                    "leader commit cursor unreadable; skipping heartbeat round",
                    &[model::log::Field::display("error", &err)],
                );
                return;
            }
        };
        self.confirm_heartbeat_round(
            term,
            (leader_commit, leader_commit_term),
            Instant::now() + HEARTBEAT_ROUND_TIMEOUT,
            false,
        );
    }

    /// Caller holds the heartbeat-round lock so periodic heartbeats cannot replace
    /// ReadIndex's dispatch in the coalescing per-peer mailboxes.
    pub(super) fn confirm_heartbeat_round(
        &self,
        term: AuthorityTerm,
        (leader_commit, leader_commit_term): (u64, AuthorityTerm),
        deadline: Instant,
        stop_at_quorum: bool,
    ) -> bool {
        let (my_last_order, _) = self.store.last_log_cursor();
        let hb = Arc::new(self.heartbeat(term, leader_commit, leader_commit_term));
        let total_peers = self.peers.len();
        let quorum = self.config.quorum();
        let probe = self.ephemeral.begin_peer_probe();
        let rx = self.dispatcher.dispatch_heartbeat(hb, deadline);

        let mut acks = 1usize;
        let mut repair_peers = Vec::new();

        for _ in 0..total_peers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((peer, Ok(reply))) => {
                    if reply.term.0 > term.0 {
                        if let Err(err) = self.step_down_to_term(reply.term.0, None, None) {
                            model::log::error(
                                "gamja-controller",
                                "failed to persist higher term on heartbeat reply",
                                &[
                                    model::log::Field::u64("term", reply.term.0),
                                    model::log::Field::display("error", &err),
                                ],
                            );
                        }
                        return false;
                    }
                    if reply.term != term {
                        continue;
                    }
                    acks += 1;
                    self.ephemeral.record_peer_reachable(
                        peer.replica_id,
                        probe,
                        reply.durable_order,
                    );
                    if let Some(from_order) = repair_from(
                        &self.store,
                        my_last_order,
                        reply.durable_order,
                        reply.durable_term,
                    ) {
                        repair_peers.push((peer, from_order));
                    }
                    if stop_at_quorum && acks >= quorum {
                        break;
                    }
                }
                Ok((peer, Err(_))) => {
                    self.ephemeral
                        .record_peer_unreachable(peer.replica_id, probe);
                }
                Err(_) => break,
            }
        }

        let confirmed = {
            let mut st = self.state.lock();
            let confirmed = acks >= quorum
                && st.role == ConsensusRole::Leader
                && st.current_term == term.0
                && self.store.raft_meta().current_term == term.0;
            if confirmed {
                st.last_quorum_ack_ms = self.lease_now_ms();
            }
            confirmed
        };

        // Repair followers on their bounded per-peer worker without spawning threads.
        let envelope = LeaderEnvelope {
            term,
            leader: self.config.replica_id,
            leader_commit,
        };
        for (peer, from_order) in repair_peers {
            self.dispatcher.dispatch_catch_up(
                peer.replica_id,
                CatchUpTask {
                    from_order,
                    envelope,
                },
            );
        }
        confirmed
    }

    /// Push the leader's commit point to followers promptly (best-effort, coalesced per peer).
    pub(super) fn fire_commit_heartbeat(
        &self,
        term: AuthorityTerm,
        leader_commit: u64,
        leader_commit_term: AuthorityTerm,
    ) {
        let hb = Arc::new(self.heartbeat(term, leader_commit, leader_commit_term));
        self.dispatcher.dispatch_commit_heartbeat(hb);
    }

    fn heartbeat(
        &self,
        term: AuthorityTerm,
        leader_commit: u64,
        leader_commit_term: AuthorityTerm,
    ) -> ConsensusHeartbeat {
        ConsensusHeartbeat {
            group: self.config.group_id,
            term,
            leader: self.config.replica_id,
            leader_commit,
            leader_commit_term,
            leader_addr: self.advertise_addr.as_ref().to_owned(),
        }
    }
}
