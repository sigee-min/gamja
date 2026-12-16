//! Dual-mode controller consensus engine (`r=1/q=1` immediate leader, `r=3/5/7` Raft-lite
//! leader election + parallel quorum log replication over mTLS `:7443`).

mod dispatcher;
mod election;
mod exec;
#[cfg(test)]
mod outbox_fence_tests;
mod peers;
mod propose;
mod read;
#[cfg(test)]
mod read_tests;
mod rpc;
#[cfg(test)]
mod tests;
mod types;

pub(crate) use exec::{CONTROLLER_API_BLOCKING_WORKERS, ConsensusExecError};
pub use read::{ReadConsistency, ReadLeader};
pub(crate) use types::ControllerTlsMaterial;
pub use types::{ConsensusRole, ProposeError};

use crate::{
    config::{ControllerConfig, ControllerPeerConfig},
    planes::{EphemeralControlPlane, EphemeralRuntime, SelfReplicaView},
    store::ControllerStore,
};
use arc_swap::ArcSwap;
use contracts::{
    controller::{ControllerPeerStatus, LeaderRedirect},
    replication::{AuthorityTerm, ReplicaId},
};
use dispatcher::PeerRpcDispatcher;
use exec::{ConsensusExecutor, DEFAULT_MAX_LINEARIZABLE_READS};
use gateway_kit::{ShutdownSignal, SupervisedWorker};
use model::{Result, time::Clock, token_bucket::MonotonicClock};
use parking_lot::{FairMutex, Mutex, MutexGuard};
use peers::{PeerRpcTransport, TlsPeerTransport};
use pki::now_ms;
use read::PendingReads;
use std::{sync::Arc, time::Instant};
use tokio::sync::watch;
use transport::DirectPeerPool;
use types::{ConsensusState, ProposeQueue, random_election_timeout};
use zeroize::Zeroizing;

/// Thread-safe Raft-lite consensus & quorum replication coordinator for `gamja-controller`.
///
/// Implements [`crate::planes::DurableControlPlane`] for strongly consistent Raft state while
/// delegating high-churn volatile runtime state (agent liveness, peer health, ephemeral events,
/// and webhook caches) to an injected [`EphemeralControlPlane`].
pub struct ConsensusEngine {
    pub(in crate::consensus) config: ControllerConfig,
    pub(in crate::consensus) advertise_addr: Arc<str>,
    pub(in crate::consensus) peers: Arc<[Arc<ControllerPeerConfig>]>,
    pub(in crate::consensus) store: Arc<ControllerStore>,
    pub(in crate::consensus) tls: Arc<ArcSwap<ControllerTlsMaterial>>,
    pub(in crate::consensus) peer_pool: DirectPeerPool,
    pub(in crate::consensus) dispatcher: PeerRpcDispatcher,
    pub(in crate::consensus) state: Mutex<ConsensusState>,
    pub(in crate::consensus) lease_clock: Arc<dyn Clock>,
    pub(in crate::consensus) propose_lock: Mutex<()>,
    pub(in crate::consensus) propose_queue: Mutex<ProposeQueue>,
    // Concurrent creates read the same catalog watermark before group commit.
    // Queue them through proposal completion, releasing before schema sync.
    pub(crate) table_id_allocation: FairMutex<()>,
    heartbeat_round: Mutex<()>,
    pending_reads: PendingReads,
    pub(in crate::consensus) executor: ConsensusExecutor,
    pub(in crate::consensus) ephemeral: Arc<dyn EphemeralControlPlane>,
    pub(in crate::consensus) revision_tx: watch::Sender<u64>,
    pub(in crate::consensus) shutdown_signal: ShutdownSignal,
    pub(in crate::consensus) worker: Mutex<Option<SupervisedWorker>>,
}

impl ConsensusEngine {
    pub fn new(
        config: ControllerConfig,
        store: Arc<ControllerStore>,
        ca_pem: Vec<u8>,
        cert_pem: Vec<u8>,
        key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let leader_grace_ms = config.heartbeat_interval_ms.saturating_mul(2);
        let ephemeral: Arc<dyn EphemeralControlPlane> = Arc::new(EphemeralRuntime::new(
            leader_grace_ms,
            &config.peers,
            &store,
        )?);
        Self::with_ephemeral(config, store, ephemeral, ca_pem, cert_pem, key_pem)
    }

    /// Construct a [`ConsensusEngine`] wired to an explicit [`EphemeralControlPlane`] port.
    pub fn with_ephemeral(
        config: ControllerConfig,
        store: Arc<ControllerStore>,
        ephemeral: Arc<dyn EphemeralControlPlane>,
        ca_pem: Vec<u8>,
        cert_pem: Vec<u8>,
        key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let tls = Arc::new(ArcSwap::from_pointee(ControllerTlsMaterial {
            ca_pem,
            cert_pem,
            key_pem,
        }));
        let transport: Arc<dyn PeerRpcTransport> =
            Arc::new(TlsPeerTransport::new(Arc::clone(&tls)));
        Self::build(
            config,
            store,
            ephemeral,
            tls,
            transport,
            Arc::new(MonotonicClock::new()),
            DEFAULT_MAX_LINEARIZABLE_READS,
        )
    }

    #[cfg(test)]
    pub(in crate::consensus) fn with_test_transport(
        config: ControllerConfig,
        store: Arc<ControllerStore>,
        transport: Arc<dyn PeerRpcTransport>,
    ) -> Result<Arc<Self>> {
        Self::with_test_hooks(
            config,
            store,
            transport,
            Arc::new(MonotonicClock::new()),
            DEFAULT_MAX_LINEARIZABLE_READS,
        )
    }

    #[cfg(test)]
    pub(in crate::consensus) fn with_test_hooks(
        config: ControllerConfig,
        store: Arc<ControllerStore>,
        transport: Arc<dyn PeerRpcTransport>,
        lease_clock: Arc<dyn Clock>,
        max_linearizable_reads: usize,
    ) -> Result<Arc<Self>> {
        let leader_grace_ms = config.heartbeat_interval_ms.saturating_mul(2);
        let ephemeral: Arc<dyn EphemeralControlPlane> = Arc::new(EphemeralRuntime::new(
            leader_grace_ms,
            &config.peers,
            &store,
        )?);
        let tls = Arc::new(ArcSwap::from_pointee(ControllerTlsMaterial {
            ca_pem: Vec::new(),
            cert_pem: Vec::new(),
            key_pem: Zeroizing::new(Vec::new()),
        }));
        Self::build(
            config,
            store,
            ephemeral,
            tls,
            transport,
            lease_clock,
            max_linearizable_reads,
        )
    }

    fn build(
        config: ControllerConfig,
        store: Arc<ControllerStore>,
        ephemeral: Arc<dyn EphemeralControlPlane>,
        tls: Arc<ArcSwap<ControllerTlsMaterial>>,
        transport: Arc<dyn PeerRpcTransport>,
        lease_clock: Arc<dyn Clock>,
        max_linearizable_reads: usize,
    ) -> Result<Arc<Self>> {
        let peer_pool = {
            let mat = tls.load();
            if mat.ca_pem.is_empty() && mat.cert_pem.is_empty() && mat.key_pem.is_empty() {
                DirectPeerPool::new_plaintext()
            } else {
                DirectPeerPool::new_mtls(&mat.ca_pem, &mat.cert_pem, &mat.key_pem)?
            }
        };
        let mut meta = store.raft_meta();
        let now = Instant::now();
        let lease_now_ms = lease_clock.now_ms();
        let is_single = config.peers.is_empty();

        if is_single && meta.current_term == 0 {
            meta = store.persist_term_and_vote(1, Some(config.replica_id))?;
        }

        let initial_role = if is_single {
            ConsensusRole::Leader
        } else {
            ConsensusRole::Follower
        };
        let advertise_addr: Arc<str> = Arc::from(config.advertise_addr.as_str());
        let peers: Arc<[Arc<ControllerPeerConfig>]> =
            config.peers.iter().cloned().map(Arc::new).collect();
        let (leader_id, leader_addr) = if is_single {
            (Some(config.replica_id), Some(Arc::clone(&advertise_addr)))
        } else {
            (None, None)
        };
        let ca_initialized = store.get_ca_root()?.is_some();
        let (revision_tx, _) = watch::channel(meta.revision);
        let election_deadline = now + random_election_timeout(&config);
        if is_single {
            ephemeral.on_become_leader(now_ms());
        }
        let dispatcher = PeerRpcDispatcher::new(&peers, Arc::clone(&store), transport);
        let executor = ConsensusExecutor::new(config.node_id.clone(), max_linearizable_reads);

        let engine = Arc::new(Self {
            config,
            advertise_addr,
            peers,
            store,
            tls,
            peer_pool,
            dispatcher,
            state: Mutex::new(ConsensusState {
                role: initial_role,
                current_term: meta.current_term,
                leader_id,
                leader_addr,
                election_deadline,
                last_quorum_ack_ms: lease_now_ms,
                last_leader_contact_ms: lease_now_ms,
                ca_initialized,
                barrier_committed_term: is_single.then_some(meta.current_term),
            }),
            lease_clock,
            propose_lock: Mutex::new(()),
            propose_queue: Mutex::new(ProposeQueue::default()),
            table_id_allocation: FairMutex::new(()),
            heartbeat_round: Mutex::new(()),
            pending_reads: PendingReads::default(),
            executor,
            ephemeral,
            revision_tx,
            shutdown_signal: ShutdownSignal::new(),
            worker: Mutex::new(None),
        });

        // For r=1 single-node mode, commit CA seed immediately so CA is ready before first request.
        if is_single {
            engine.ensure_ca_seed_committed()?;
        }

        Ok(engine)
    }

    /// Start the background election / heartbeat driver thread (no-op for `r=1`).
    pub fn start_background(self: &Arc<Self>) -> Result<()> {
        if self.config.peers.is_empty() {
            return Ok(());
        }
        let mut slot = self.worker.lock();
        if slot.is_some() {
            return Ok(());
        }
        let engine = self.clone();
        let worker = SupervisedWorker::spawn_with_signal(
            format!("gamja-ctrl-raft-{}", self.config.node_id),
            self.shutdown_signal.clone(),
            move |signal| {
                engine.background_loop(&signal);
                Ok(())
            },
        )?;
        *slot = Some(worker);
        Ok(())
    }

    /// Execute an inbound Raft consensus progress RPC (`vote`, `heartbeat`, `replicate`)
    /// on the reserved consensus worker lane, isolated from Tokio's `spawn_blocking` pool.
    pub(crate) async fn run_consensus_progress<T, F>(
        &self,
        worker_label: &'static str,
        task: F,
    ) -> std::result::Result<T, ConsensusExecError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.executor
            .run_consensus_progress(worker_label, task)
            .await
    }

    pub fn shutdown(&self) {
        self.shutdown_signal.notify_shutdown();
        self.executor.shutdown();
        self.dispatcher.stop_accepting();
        if let Some(worker) = self.worker.lock().take() {
            let _ = worker.shutdown();
        }
        self.dispatcher.join_workers();
    }

    pub fn config(&self) -> &ControllerConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<ControllerStore> {
        &self.store
    }

    /// Access the decoupled [`EphemeralControlPlane`] port for volatile runtime state.
    pub fn ephemeral(&self) -> &Arc<dyn EphemeralControlPlane> {
        &self.ephemeral
    }

    /// Access the bounded outbound direct-peer client pool (`AgentClient` / `TableClient` / RPC extensions).
    pub fn peer_pool(&self) -> &DirectPeerPool {
        &self.peer_pool
    }

    /// Atomically reload controller mTLS credentials and invalidate stale cached peer clients.
    pub fn reload_tls(
        &self,
        ca_pem: Vec<u8>,
        cert_pem: Vec<u8>,
        key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<()> {
        self.peer_pool.reload_mtls(&ca_pem, &cert_pem, &key_pem)?;
        self.tls.store(Arc::new(ControllerTlsMaterial {
            ca_pem,
            cert_pem,
            key_pem,
        }));
        Ok(())
    }

    pub fn subscribe_revision(&self) -> watch::Receiver<u64> {
        self.revision_tx.subscribe()
    }

    pub fn role(&self) -> ConsensusRole {
        self.state.lock().role
    }

    pub fn is_leader(&self) -> bool {
        self.role() == ConsensusRole::Leader
    }

    /// Term for which this leader has committed its startup Raft Noop barrier, if any.
    pub fn barrier_committed_term(&self) -> Option<u64> {
        self.state.lock().barrier_committed_term
    }

    pub(super) fn lease_now_ms(&self) -> u64 {
        self.lease_clock.now_ms()
    }

    pub(super) fn lease_elapsed_ms(&self, since_ms: u64) -> u64 {
        self.lease_now_ms().saturating_sub(since_ms)
    }

    /// Conservative millisecond-clock window check: both `Clock::now_ms` readings are floored,
    /// so `elapsed_ms` can trail true elapsed time by up to 1 ms. Requiring `elapsed_ms < window_ms`
    /// ensures a lease is never treated as valid once its true age exceeds `window_ms`.
    pub(super) fn lease_within_window(&self, since_ms: u64, window_ms: u64) -> bool {
        self.lease_elapsed_ms(since_ms) < window_ms
    }

    pub(super) fn leader_lease_expired(&self, last_quorum_ack_ms: u64) -> bool {
        !self.lease_within_window(last_quorum_ack_ms, self.config.election_timeout_min_ms)
    }

    /// Whether this controller is currently part of an active healthy quorum (for `/readyz`).
    pub fn has_active_quorum(&self) -> bool {
        if self.config.peers.is_empty() {
            return true;
        }
        let st = self.state.lock();
        let lease_window_ms = self.config.election_timeout_max_ms;
        match st.role {
            ConsensusRole::Leader => {
                self.lease_within_window(st.last_quorum_ack_ms, lease_window_ms)
            }
            ConsensusRole::Follower => {
                st.leader_id.is_some()
                    && self.lease_within_window(st.last_leader_contact_ms, lease_window_ms)
            }
            ConsensusRole::Candidate => false,
        }
    }

    pub fn leader_redirect(&self, message: &str) -> LeaderRedirect {
        let st = self.state.lock();
        LeaderRedirect {
            leader_id: st.leader_id,
            leader_addr: st.leader_addr.as_deref().map(str::to_owned),
            term: AuthorityTerm(st.current_term),
            message: message.to_owned(),
        }
    }

    /// Return current status of all controller replicas (self + peers) for `ClusterSnapshot`.
    pub fn controller_statuses(&self) -> Vec<ControllerPeerStatus> {
        let (is_leader, leader_id) = {
            let st = self.state.lock();
            (st.role == ConsensusRole::Leader, st.leader_id)
        };
        let (self_order, _) = self.store.last_log_cursor();
        self.ephemeral.controller_statuses(
            SelfReplicaView {
                replica_id: self.config.replica_id,
                node_id: &self.config.node_id,
                addr: &self.config.advertise_addr,
                durable_order: self_order,
                is_leader,
                leader_id,
            },
            &self.peers,
        )
    }

    fn demote_locked(
        &self,
        mut st: MutexGuard<'_, ConsensusState>,
        leader_id: Option<ReplicaId>,
        leader_addr: Option<Arc<str>>,
    ) {
        st.role = ConsensusRole::Follower;
        st.leader_id = leader_id;
        st.leader_addr = leader_addr;
        st.barrier_committed_term = None;
        st.election_deadline = Instant::now() + random_election_timeout(&self.config);
        drop(st);
        self.ephemeral.on_step_down();
    }

    pub(super) fn step_down_to_term(
        &self,
        higher_term: u64,
        leader_id: Option<ReplicaId>,
        leader_addr: Option<Arc<str>>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        if higher_term > st.current_term {
            if let Err(err) = self.store.persist_term_and_vote(higher_term, None) {
                self.demote_locked(st, None, None);
                return Err(err);
            }
            st.current_term = higher_term;
        }
        self.demote_locked(st, leader_id, leader_addr);
        Ok(())
    }

    pub(super) fn step_down_quorum_lost(&self) {
        let st = self.state.lock();
        if st.role == ConsensusRole::Leader {
            self.demote_locked(st, None, None);
        }
    }
}

impl Drop for ConsensusEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}
