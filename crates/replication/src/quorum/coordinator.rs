//! Primary [`QuorumCoordinator`] construction, accessors, and worker lifecycle.

use super::{
    QuorumConfig, QuorumPeer,
    state::{
        LifecycleState, PeerQueue, PeerTrack, QuorumIdentity, QuorumLifecycle, QuorumProgress,
        QuorumStorage, SharedState,
    },
    worker::peer_worker_loop,
};
use crate::{ReplState, ReplicatedLog};
use contracts::replication::{
    AuthorityTerm, PeerStatus, ReplicaGroupId, ReplicaId, ReplicatedBatch, quorum_size,
};
use model::{Error, OrderedMutex, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence + Condvar coordination.
use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

/// Tier 1 Quorum coordinator attached to a Primary approval runtime (`pool::approval::Runtime`).
pub struct QuorumCoordinator {
    pub(super) shared: Arc<SharedState>,
    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    pub(super) network: Option<(Arc<dyn super::Network>, Vec<QuorumPeer>)>,
    /// Serializes global Raft order assignment + quorum replication across all `MicroStoreShard`s.
    batch_order: parking_lot::Mutex<()>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for quorum worker handles.
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl QuorumCoordinator {
    /// Start a Tier 1 Primary coordinator and spawn `peers.len()` persistent peer-sender threads.
    ///
    /// The coordinator starts from the committed floor of its log, never from the held log end:
    /// a leader only commits by counting replicas of an entry of its own term (Raft section
    /// 5.4.2). When it holds an uncommitted tail it appends a leadership barrier in `config.term`
    /// and replicates it; quorum on the barrier commits the tail before any new write. If that
    /// quorum is not reached yet the tail stays uncommitted and invisible until the first write
    /// of this term reaches quorum.
    pub fn new(
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
        state: Arc<ReplState>,
        log: Arc<ReplicatedLog>,
    ) -> Result<Arc<Self>> {
        let initial = log.last_log()?;
        let (initial_order, initial_term) = (initial.order, initial.term);
        validate_coordinator_config(&config, &peers, initial_order, initial_term)?;
        if log.group() != config.group {
            return Err(Error::InvalidArgument(
                "replicated log group does not match QuorumCoordinator".into(),
            ));
        }

        // Persist and check monotonic authority term fail-closed BEFORE accepting leadership.
        let meta = state.ensure_meta(config.group, config.replica, config.term)?;
        if meta.current_term > config.term {
            return Err(Error::Conflict(
                format!(
                    "configured primary term {} precedes durable term {}",
                    config.term, meta.current_term
                )
                .into(),
            ));
        }

        let committed = log.committed_floor()?.min(initial_order);
        if committed > 0 {
            log.commit_through(committed)?;
        }

        let quorum = quorum_size(1 + peers.len());
        let peer_tracks: Vec<Arc<PeerTrack>> = peers
            .iter()
            .map(|peer| {
                Arc::new(PeerTrack {
                    replica: peer.replica,
                    node: peer.node.clone(),
                    reachable: AtomicBool::new(true),
                    durable_order: AtomicU64::new(0),
                    queue: PeerQueue::new(
                        #[cfg(any(test, feature = "test-diagnostics"))]
                        peer.replica,
                    ),
                })
            })
            .collect();

        let shared = Arc::new(SharedState {
            identity: QuorumIdentity {
                group: config.group,
                replica: config.replica,
                term: config.term,
                quorum,
                rpc_timeout: config.rpc_timeout,
            },
            storage: QuorumStorage { state, log },
            progress: QuorumProgress {
                current_term: AtomicU64::new(meta.current_term.get()),
                committed_order: AtomicU64::new(committed),
                stepped_down: AtomicBool::new(false),
                fenced: AtomicBool::new(false),
            },
            lifecycle: QuorumLifecycle {
                state: OrderedMutex::new(LifecycleState {
                    draining: false,
                    in_flight: 0,
                }),
                changed: Condvar::new(),
                last_cursor: OrderedMutex::new((initial_order, initial_term)),
            },
            peers: peer_tracks,
        });

        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        let (peers, network) = match config.network {
            Some(net) => (Vec::new(), Some((net, peers))),
            None => (peers, None),
        };
        let handles = spawn_peer_workers(&shared, peers)?;

        let coordinator = Arc::new(Self {
            #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
            network,
            shared,
            batch_order: parking_lot::Mutex::new(()),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for quorum worker handles.
            workers: Mutex::new(handles),
        });
        if committed < initial_order {
            coordinator.commit_held_tail()?;
        }
        Ok(coordinator)
    }

    /// Append and replicate a leadership barrier so that quorum on it commits the held tail.
    ///
    /// Fails only when the barrier cannot be appended or committed locally, or a higher term
    /// deposed this leader; a barrier still short of quorum is left for the next write.
    fn commit_held_tail(&self) -> Result<()> {
        let identity = &self.shared.identity;
        let log = &self.shared.storage.log;
        let (prev, barrier) = log.append_barrier(identity.term)?;
        let order = barrier.order;
        *self.shared.lifecycle.last_cursor.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum cursor lock poisoned".into())
        })? = (order, identity.term);
        let batch = ReplicatedBatch {
            group: identity.group,
            term: identity.term,
            leader: identity.replica,
            prev_order: prev.order,
            prev_term: prev.term,
            entry_term: identity.term,
            leader_commit: self.committed_order(),
            entries: vec![barrier],
        };
        match self.replicate_batch(batch) {
            Ok(()) => log.commit_through(order).map(|_| ()),
            Err(error) if self.shared.is_deposed() => Err(error),
            Err(_) => Ok(()),
        }
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.shared.identity.group
    }

    #[cfg(test)]
    pub(super) fn shared_for_test(&self) -> &Arc<SharedState> {
        &self.shared
    }

    pub fn replica(&self) -> ReplicaId {
        self.shared.identity.replica
    }

    pub fn term(&self) -> AuthorityTerm {
        self.shared.identity.term
    }

    pub fn current_term(&self) -> AuthorityTerm {
        AuthorityTerm(self.shared.progress.current_term.load(Ordering::Acquire))
    }

    pub fn committed_order(&self) -> u64 {
        self.shared.progress.committed_order.load(Ordering::Acquire)
    }

    pub fn quorum_size(&self) -> usize {
        self.shared.identity.quorum
    }

    pub fn is_stepped_down(&self) -> bool {
        self.shared.is_deposed()
    }

    /// Whether this coordinator was deposed specifically by observing a strictly higher term
    /// (as opposed to a same-term `planned_step_down`).
    pub fn is_deposed_by_higher_term(&self) -> bool {
        self.current_term() > self.shared.identity.term
    }

    /// Acquire the node-wide Raft batch-order serialization lock so Shard 0 and secondary
    /// shards `1..K-1` append and replicate contiguous global orders without races.
    pub fn lock_batch_order(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.batch_order.lock()
    }

    pub fn replicated_log(&self) -> &Arc<ReplicatedLog> {
        &self.shared.storage.log
    }

    pub fn repl_state(&self) -> &Arc<ReplState> {
        &self.shared.storage.state
    }

    /// Return current reachability and durable progress for all configured peers.
    pub fn peer_statuses(&self) -> Vec<PeerStatus> {
        self.shared
            .peers
            .iter()
            .map(|p| PeerStatus {
                replica: p.replica,
                node: p.node.clone(),
                reachable: p.reachable.load(Ordering::Acquire),
                durable_order: p.durable_order.load(Ordering::Acquire),
            })
            .collect()
    }

    /// Signal all peer queues to close without blocking on thread join (for non-blocking demotion).
    pub fn close_queues(&self) {
        for peer in &self.shared.peers {
            peer.queue.close();
        }
    }

    /// Cleanly signal and join all `r - 1` persistent peer-sender threads (idempotent).
    ///
    /// A still-authoritative primary first hands its commit index to reachable peers (bounded by
    /// `rpc_timeout`), so entries it committed become visible on followers before it goes away.
    pub fn shutdown(&self) {
        if !self.shared.is_deposed() {
            self.flush_peers(Instant::now() + self.shared.identity.rpc_timeout);
        }
        self.close_queues();
        let handles = match self.workers.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => {
                self.shared.fence_poisoned();
                return;
            }
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for QuorumCoordinator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn validate_coordinator_config(
    config: &QuorumConfig,
    peers: &[QuorumPeer],
    initial_order: u64,
    initial_term: AuthorityTerm,
) -> Result<()> {
    config.validate_membership(peers)?;
    if (initial_order == 0) != (initial_term == AuthorityTerm::ZERO) || initial_term > config.term {
        return Err(Error::InvalidArgument(
            "invalid initial approval cursor for QuorumCoordinator".into(),
        ));
    }
    Ok(())
}

fn spawn_peer_workers(
    shared: &Arc<SharedState>,
    peers: Vec<QuorumPeer>,
) -> Result<Vec<JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(peers.len());
    for (idx, peer) in peers.into_iter().enumerate() {
        for (kind, fence) in [("append", false), ("fence", true)] {
            let shared_ref = shared.clone();
            let track = shared.peers[idx].clone();
            let client = peer.client.clone();
            match thread::Builder::new()
                .name(format!("pool-repl-{kind}-{idx}"))
                .spawn(move || peer_worker_loop(shared_ref, track, client, fence))
            {
                Ok(handle) => handles.push(handle),
                Err(error) => {
                    for track in &shared.peers {
                        track.queue.close();
                    }
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(Error::Io(error));
                }
            }
        }
    }
    Ok(handles)
}
