//! Primary authority step-down, in-flight draining, and peer commit-handoff flushing.

use super::{
    QuorumCoordinator,
    state::{BarrierState, PeerCommand, PeerTrack, VoteState},
};
use contracts::replication::{AuthorityTerm, ReadFenceRequest};
use model::{Error, Result};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

impl QuorumCoordinator {
    /// Notify this primary to step down after observing a strictly higher authority term.
    pub fn step_down(&self, higher_term: AuthorityTerm) {
        if higher_term > self.shared.identity.term {
            self.shared.handle_stale_term(higher_term);
        } else {
            self.shared
                .progress
                .stepped_down
                .store(true, Ordering::Release);
        }
    }

    /// Gracefully step down leadership from `expected_term`:
    /// 1. Stops admitting new batches (`begin_batch` / `read_fence` reject with `Conflict`).
    /// 2. Waits up to `timeout` for all already-admitted in-flight quorum batches and read
    ///    fences to settle and flushes queued peer replication work, then hands the final
    ///    commit index to peers.
    /// 3. Persists the committed order cursor and fences local authority for `expected_term`.
    pub fn planned_step_down(
        &self,
        expected_term: AuthorityTerm,
        timeout: Duration,
    ) -> Result<(AuthorityTerm, u64)> {
        self.validate_step_down_term(expected_term)?;

        let deadline = Instant::now() + timeout;
        if let Some(already_settled) = self.drain_in_flight_batches(deadline)? {
            return Ok(already_settled);
        }

        self.flush_peers(deadline);
        self.persist_step_down_cursor()
    }

    fn validate_step_down_term(&self, expected_term: AuthorityTerm) -> Result<()> {
        expected_term.validate()?;
        if expected_term != self.shared.identity.term {
            return Err(Error::Conflict(format!(
                "planned step-down expected_term {expected_term} does not match active primary term {}",
                self.shared.identity.term
            ).into()));
        }
        let observed = self.current_term();
        if observed > self.shared.identity.term {
            return Err(Error::Conflict(
                format!(
                    "Tier 1 primary (term {}) was already deposed by higher term {observed}",
                    self.shared.identity.term
                )
                .into(),
            ));
        }
        Ok(())
    }

    fn drain_in_flight_batches(&self, deadline: Instant) -> Result<Option<(AuthorityTerm, u64)>> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() && lifecycle.in_flight == 0 {
            let current = self.current_term();
            if current > self.shared.identity.term {
                return Err(Error::Conflict(
                    format!(
                        "Tier 1 primary (term {}) was already deposed by higher term {current}",
                        self.shared.identity.term
                    )
                    .into(),
                ));
            }
            return Ok(Some((self.shared.identity.term, self.committed_order())));
        }
        lifecycle.draining = true;
        while lifecycle.in_flight > 0 {
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::ResourceExhausted(
                    "planned step-down timed out waiting for in-flight batches".into(),
                ));
            }
            let (next, _) = self
                .shared
                .wait_lifecycle_timeout(lifecycle, deadline.saturating_duration_since(now))
                .map_err(|_| {
                    self.shared.fence_poisoned();
                    Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
                })?;
            lifecycle = next;
        }
        Ok(None)
    }

    /// Best-effort handoff flush before fencing local workers: every reachable peer finishes its
    /// queued batches and then learns the final commit index through a read fence, so committed
    /// entries become visible on followers without waiting for the next leader's first message.
    pub(super) fn flush_peers(&self, deadline: Instant) {
        let committed = self.committed_order();
        if committed == 0 || self.shared.peers.is_empty() {
            return;
        }
        let reachable: Vec<&Arc<PeerTrack>> = self
            .shared
            .peers
            .iter()
            .filter(|p| {
                p.reachable.load(Ordering::Acquire) && self.configuration().is_voter(p.replica)
            })
            .collect();
        if reachable.is_empty() {
            return;
        }
        let request = ReadFenceRequest {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            read_order: committed,
        };
        #[cfg(any(test, feature = "test-diagnostics"))]
        let _round = self.trace_round(committed, true);
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        if self.config.network.is_some() {
            self.fan_out_votes(|votes| PeerCommand::ReadFence { request, votes });
            return;
        }
        let votes = VoteState::new(self.replica(), reachable.len(), self.configuration_id());
        let barrier = BarrierState::new(reachable.len());
        for peer in reachable {
            let fence = PeerCommand::ReadFence {
                request,
                votes: votes.clone(),
            };
            if !peer.queue.try_push(fence) {
                votes.record_failure();
            }
            if !peer.queue.try_push(PeerCommand::Barrier(barrier.clone())) {
                barrier.arrive();
            }
        }
        barrier.wait_until(deadline);
    }

    fn persist_step_down_cursor(&self) -> Result<(AuthorityTerm, u64)> {
        let current = self.current_term();
        if current > self.shared.identity.term {
            self.shared
                .progress
                .stepped_down
                .store(true, Ordering::Release);
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) was deposed by higher term {current} during step-down",
                self.shared.identity.term
            ).into()));
        }

        let final_order = self.committed_order();
        if final_order > 0 {
            let committed_term =
                self.shared
                    .storage
                    .log
                    .term_at(final_order)?
                    .ok_or_else(|| {
                        Error::Corruption(
                            "committed order missing creation term during step-down".into(),
                        )
                    })?;
            self.shared.storage.state.record_committed(
                self.shared.identity.term,
                final_order,
                committed_term,
            )?;
        }
        self.shared
            .progress
            .stepped_down
            .store(true, Ordering::Release);
        Ok((self.shared.identity.term, final_order))
    }
}
