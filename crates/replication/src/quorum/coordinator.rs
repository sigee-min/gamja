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
    pub(super) config: QuorumConfig,
    pub(super) peers: Vec<QuorumPeer>,
    /// Serializes global Raft order assignment + quorum replication across all `MicroStoreShard`s.
    batch_order: parking_lot::Mutex<()>,
    pub(super) pending:
        parking_lot::Mutex<Option<(ReplicatedBatch, contracts::replication::Configuration)>>,
    pub(super) last_quorum: AtomicU64,
    pub(crate) presence: Option<Arc<crate::LeaderPresence>>,
    started: Instant,
    pub(crate) transfer: parking_lot::Mutex<Option<crate::applier::Transfer>>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for quorum worker handles.
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl QuorumCoordinator {
    /// Start a Tier 1 Primary coordinator and spawn `peers.len()` persistent peer-sender threads.
    ///
    /// The candidate must replicate and project the barrier before exposing this coordinator.
    pub(crate) fn new(
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
        state: Arc<ReplState>,
        log: Arc<ReplicatedLog>,
        configuration: contracts::replication::Configuration,
        presence: Option<Arc<crate::LeaderPresence>>,
    ) -> Result<Arc<Self>> {
        let initial = log.last_log()?;
        let (initial_order, initial_term) = (initial.order, initial.term);
        validate_coordinator_config(&config, &peers, initial_order, initial_term)?;
        if log.group() != config.group {
            return Err(Error::InvalidArgument(
                "replicated log group does not match QuorumCoordinator".into(),
            ));
        }

        let meta = state
            .load_meta()?
            .ok_or_else(|| Error::conflict("uninitialized replica"))?;
        if meta.group != config.group
            || meta.replica != config.replica
            || meta.current_term != config.term
            || meta.leader != Some(config.replica)
            || meta.voted_for != Some(config.replica)
        {
            return Err(Error::conflict("leadership no longer matches the election"));
        }
        let committed = log.committed_floor()?.min(initial_order);
        if committed > 0 {
            log.commit_through(committed)?;
        }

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
                configuration: arc_swap::ArcSwap::from_pointee(crate::state::Installed::new(
                    configuration,
                )?),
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
                    changing: false,
                    in_flight: 0,
                }),
                changed: Condvar::new(),
                last_cursor: OrderedMutex::new((initial_order, initial_term)),
            },
            peers: peer_tracks,
        });

        let workers = peers.as_slice();
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        let workers = if config.network.is_some() {
            &[]
        } else {
            workers
        };
        let handles = spawn_peer_workers(&shared, workers)?;
        let coordinator = Arc::new(Self {
            config,
            peers,
            shared,
            batch_order: parking_lot::Mutex::new(()),
            pending: parking_lot::Mutex::new(None),
            last_quorum: AtomicU64::new(0),
            presence,
            started: Instant::now(),
            transfer: parking_lot::Mutex::new(None),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for quorum worker handles.
            workers: Mutex::new(handles),
        });
        Ok(coordinator)
    }

    pub(crate) fn append_control(
        &self,
        config: Option<&contracts::replication::Configuration>,
    ) -> Result<ReplicatedBatch> {
        let identity = &self.shared.identity;
        let log = &self.shared.storage.log;
        let (prev, barrier) = log.append_control(identity.term, config)?;
        Ok(ReplicatedBatch {
            group: identity.group,
            term: identity.term,
            leader: identity.replica,
            prev_order: prev.order,
            prev_term: prev.term,
            entry_term: identity.term,
            leader_commit: self.committed_order(),
            entries: vec![barrier],
        })
    }

    pub(crate) fn checkpoint_time(&self) -> std::time::Duration {
        #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
        if let Some(network) = &self.config.network {
            return std::time::Duration::from_millis(network.now());
        }
        self.started.elapsed()
    }
    pub(crate) fn checkpoint_deadline(&self) -> std::time::Duration {
        self.checkpoint_time()
            .saturating_add(self.config.rpc_timeout.saturating_mul(2))
    }

    /// Run from the agent's RPC interval tick, including when no client is active.
    pub fn expire_checkpoint(&self) -> bool {
        self.transfer.try_lock().is_some_and(|mut active| {
            active
                .take_if(|cut| cut.expires <= self.checkpoint_time())
                .is_some()
        })
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.shared.identity.group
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

    pub fn configuration(&self) -> Arc<contracts::replication::Configuration> {
        self.shared.identity.configuration.load().config.clone()
    }
    pub(super) fn configuration_id(&self) -> [u8; 32] {
        self.shared.identity.configuration.load().id()
    }

    pub fn quorum_size(&self) -> usize {
        quorum_size(self.configuration().voters.len())
    }

    pub fn is_stepped_down(&self) -> bool {
        self.shared.is_deposed()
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
    peers: &[QuorumPeer],
) -> Result<Vec<JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(peers.len());
    for (idx, peer) in peers.iter().enumerate() {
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
