use super::{
    ConsensusEngine,
    peers::PeerReplicateResult,
    types::{ConsensusRole, PendingProposal, ProposalWaiterTx, ProposeError},
};
use crate::{
    ca::CaRootRecord,
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{
    controller::LeaderRedirect,
    replication::{AuthorityTerm, ReplicatedBatch},
};
use model::{Error, Result};
use std::{
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

const MAX_GROUP_COMMIT_COMMANDS: usize = 32;
const GROUP_COMMIT_COALESCE_WINDOW: Duration = Duration::from_micros(250);

struct FlusherGuard<'a> {
    engine: &'a ConsensusEngine,
    armed: bool,
}

impl Drop for FlusherGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut q = self.engine.propose_queue.lock();
            q.flushing = false;
        }
    }
}

impl ConsensusEngine {
    /// Ensure this node is currently Leader (and CA is bootstrapped); else return `ProposeError::NotLeader`.
    pub fn require_leader(&self) -> std::result::Result<AuthorityTerm, ProposeError> {
        let (term, needs_ca) = {
            let st = self.state.lock();
            if st.role != ConsensusRole::Leader {
                return Err(ProposeError::NotLeader(LeaderRedirect {
                    leader_id: st.leader_id,
                    leader_addr: st.leader_addr.as_deref().map(str::to_owned),
                    term: AuthorityTerm(st.current_term),
                    message: if st.leader_addr.is_some() {
                        "redirecting to active controller leader".into()
                    } else {
                        "controller quorum unavailable: no active leader".into()
                    },
                }));
            }
            (st.current_term, !st.ca_initialized)
        };
        if !self.peers.is_empty() {
            let expired = {
                let st = self.state.lock();
                self.leader_lease_expired(st.last_quorum_ack_ms)
            };
            if expired {
                self.step_down_quorum_lost();
                return Err(ProposeError::NoQuorum(
                    "controller leader lost quorum lease".into(),
                ));
            }
        }
        if needs_ca && let Err(err) = self.ensure_ca_seed_committed() {
            model::log::warn(
                "gamja-controller",
                "leader ca-seed commit failed during require_leader",
                &[
                    model::log::Field::u64("term", term),
                    model::log::Field::display("error", &err),
                ],
            );
        }
        Ok(AuthorityTerm(term))
    }

    /// Canonical fence for leader-only external side effects (webhook delivery,
    /// outbox replay dispatch): the node must still be the quorum-backed leader
    /// *and* still hold exactly the `authority` term that authorized the effect.
    /// A follower or a leader whose term has moved on fails closed with a
    /// `NotLeader` redirect before the effect runs.
    pub fn require_leader_term(
        &self,
        authority: AuthorityTerm,
    ) -> std::result::Result<(), ProposeError> {
        let current = self.require_leader()?;
        if current != authority {
            return Err(ProposeError::NotLeader(self.leader_redirect(
                "controller leadership term superseded; side effect fenced",
            )));
        }
        Ok(())
    }

    /// Propose a deterministic `ControllerCommand` through the Leader Group-Commit waiter queue,
    /// coalescing concurrent callers into a single batched Raft replication + single `fsync`.
    pub fn propose(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        if !self.is_leader() {
            return Err(ProposeError::NotLeader(
                self.leader_redirect("not leader; follow leader_addr"),
            ));
        }
        // Sync waiter channel for Raft group-commit coalescing on controller OS threads.
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(1);
        let become_flusher = {
            let mut q = self.propose_queue.lock();
            q.pending.push_back(PendingProposal { command, tx });
            if !q.flushing {
                q.flushing = true;
                true
            } else {
                false
            }
        };
        if become_flusher {
            self.run_group_commit_flusher();
        }
        // The flusher may have staged or committed this command before the
        // waiter channel was dropped, so the outcome is open.
        rx.recv().unwrap_or_else(|_| {
            Err(ProposeError::Other(Error::outcome_unknown(
                "controller group-commit waiter channel dropped",
            )))
        })
    }

    fn run_group_commit_flusher(&self) {
        let mut guard = FlusherGuard {
            engine: self,
            armed: true,
        };
        let mut flushed_in_turn = false;
        loop {
            let now = Instant::now();
            let should_linger = {
                let mut q = self.propose_queue.lock();
                if q.pending.is_empty() {
                    q.flushing = false;
                    guard.armed = false;
                    return;
                }
                if flushed_in_turn {
                    // Another caller arrived while the previous flush was in-flight.
                    q.last_multi_batch_at = Some(now);
                }
                !self.shutdown_signal.is_stopped() && q.should_linger(now, flushed_in_turn)
            };
            if should_linger {
                let _ = self
                    .shutdown_signal
                    .wait_timeout(GROUP_COMMIT_COALESCE_WINDOW);
            }

            let batch_items: Vec<PendingProposal> = {
                let mut q = self.propose_queue.lock();
                if q.pending.is_empty() {
                    q.flushing = false;
                    guard.armed = false;
                    return;
                }
                let take = q.pending.len().min(MAX_GROUP_COMMIT_COMMANDS);
                if take > 1 {
                    q.last_multi_batch_at = Some(Instant::now());
                }
                q.pending.drain(..take).collect()
            };

            let mut cmds = Vec::with_capacity(batch_items.len());
            let mut waiters = Vec::with_capacity(batch_items.len());
            for item in batch_items {
                cmds.push(item.command);
                waiters.push(item.tx);
            }
            let single = cmds.len() == 1;
            let mut cmd_iter = cmds.into_iter();
            let Some(first_cmd) = cmd_iter.next() else {
                continue;
            };
            let proposal = if single {
                first_cmd
            } else {
                let mut all = Vec::with_capacity(1 + cmd_iter.len());
                all.push(first_cmd);
                all.extend(cmd_iter);
                ControllerCommand::Batch { commands: all }
            };

            let result = {
                let _lock = self.propose_lock.lock();
                self.propose_locked(proposal)
            };

            deliver_proposal_outcomes(single, waiters, result);
            flushed_in_turn = true;
        }
    }

    fn propose_locked(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        let term = {
            let st = self.state.lock();
            if st.role != ConsensusRole::Leader {
                return Err(ProposeError::NotLeader(LeaderRedirect {
                    leader_id: st.leader_id,
                    leader_addr: st.leader_addr.as_deref().map(str::to_owned),
                    term: AuthorityTerm(st.current_term),
                    message: if st.leader_addr.is_some() {
                        "not leader; follow leader_addr".into()
                    } else {
                        "controller quorum unavailable".into()
                    },
                }));
            }
            AuthorityTerm(st.current_term)
        };

        let batch = Arc::new(self.store.stage_leader_batch(term, &command)?);
        let target_order = batch.last_order();

        if !self.peers.is_empty()
            && let Err(err) = self.replicate_batch_to_quorum(&batch)
        {
            // Raft §5.3 Log Matching: NEVER truncate and reuse `(term, order)` while staying
            // Leader in the same term. Leave the uncommitted entry in `catchup.log` and step down
            // immediately so a higher term `T' > T` safely reconciles or overwrites it.
            self.step_down_quorum_lost();
            // Peers may already hold the batch: the outcome is open.
            return Err(err.after_local_append());
        }

        // Quorum (>= q replicas) has durably fsynced `batch` -> commit & apply locally!
        let outcomes = self
            .store
            .apply_committed_up_to(target_order)
            .map_err(|err| ProposeError::from(err).after_local_append())?;
        let meta = self.store.raft_meta();
        let _ = self.revision_tx.send(meta.revision);
        if self
            .store
            .get_ca_root()
            .map_err(|err| ProposeError::from(err).after_local_append())?
            .is_some()
        {
            self.state.lock().ca_initialized = true;
        }

        // Push commit index to followers promptly (best-effort async fire-and-forget).
        if !self.peers.is_empty() {
            let (leader_commit, leader_commit_term) = self.store.commit_cursor()?;
            self.fire_commit_heartbeat(term, leader_commit, leader_commit_term);
        }

        let outcome = outcomes
            .into_iter()
            .find(|(ord, _)| *ord == target_order)
            .map(|(_, o)| o)
            .unwrap_or(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            });
        Ok(outcome)
    }

    pub(super) fn ensure_ca_seed_committed(&self) -> Result<()> {
        if self.store.get_ca_root()?.is_some() {
            self.state.lock().ca_initialized = true;
            return Ok(());
        }
        let seed_path = self.config.ca_seed_path();
        if !seed_path.is_file() {
            return Ok(());
        }
        let raw = model::fs::read_bounded(&seed_path, contracts::validation::MAX_CONFIG_BYTES)?;
        let root: CaRootRecord = serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid ca-seed.json".into()))?;
        self.propose(ControllerCommand::InitCa {
            root: Box::new(root),
        })
        .map(|_| ())
        .map_err(Error::from)
    }

    fn replicate_batch_to_quorum(
        &self,
        batch: &Arc<ReplicatedBatch>,
    ) -> std::result::Result<(), ProposeError> {
        let quorum = self.config.quorum();
        let total_peers = self.peers.len();
        let deadline = Instant::now() + Duration::from_millis(1_200);
        let probe = self.ephemeral.begin_peer_probe();
        let rx = self
            .dispatcher
            .dispatch_replicate(Arc::clone(batch), deadline);

        let mut acks = 1usize; // self already fsynced locally
        let mut received = 0usize;

        while received < total_peers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((peer_id, PeerReplicateResult::Accepted { durable_order })) => {
                    received += 1;
                    acks += 1;
                    self.ephemeral
                        .record_peer_reachable(peer_id, probe, durable_order);
                    if acks >= quorum {
                        self.state.lock().last_quorum_ack_ms = self.lease_now_ms();
                        return Ok(());
                    }
                }
                Ok((peer_id, PeerReplicateResult::StaleTerm { current_term })) => {
                    let _ = peer_id;
                    self.step_down_to_term(current_term.0, None, None)?;
                    return Err(ProposeError::NotLeader(
                        self.leader_redirect("stepped down on higher controller term"),
                    ));
                }
                Ok((peer_id, PeerReplicateResult::Unavailable)) => {
                    received += 1;
                    self.ephemeral.record_peer_unreachable(peer_id, probe);
                }
                Err(_) => break,
            }
        }

        if acks >= quorum {
            self.state.lock().last_quorum_ack_ms = self.lease_now_ms();
            Ok(())
        } else {
            Err(ProposeError::NoQuorum(format!(
                "controller quorum unavailable ({acks}/{quorum} replicas acknowledged)"
            )))
        }
    }
}

pub(super) fn deliver_proposal_outcomes(
    single: bool,
    waiters: Vec<ProposalWaiterTx>,
    result: std::result::Result<ApplyOutcome, ProposeError>,
) {
    match result {
        Ok(ApplyOutcome::Batch(outcomes)) if !single => {
            let mut out_iter = outcomes.into_iter();
            for tx in waiters {
                let reply = match out_iter.next() {
                    Some(outcome) => Ok(outcome),
                    None => Err(ProposeError::Other(Error::outcome_unknown(
                        "batch outcome count mismatch",
                    ))),
                };
                let _ = tx.send(reply);
            }
        }
        Ok(_) if !single => {
            for tx in waiters {
                let _ = tx.send(Err(ProposeError::Other(Error::outcome_unknown(
                    "batch outcome count mismatch",
                ))));
            }
        }
        Ok(outcome) => {
            let mut iter = waiters.into_iter().peekable();
            while let Some(tx) = iter.next() {
                if iter.peek().is_none() {
                    let _ = tx.send(Ok(outcome));
                    break;
                }
                let _ = tx.send(Ok(outcome.clone()));
            }
        }
        Err(err) => {
            let mut iter = waiters.into_iter().peekable();
            while let Some(tx) = iter.next() {
                if iter.peek().is_none() {
                    let _ = tx.send(Err(err));
                    break;
                }
                let _ = tx.send(Err(err.duplicate()));
            }
        }
    }
}
