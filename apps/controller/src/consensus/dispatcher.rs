//! Bounded per-peer consensus RPC dispatcher.
//!
//! Each peer owns at most one dedicated OS worker thread backed by a fixed-size coalescing
//! mailbox (`vote`, `replicate`, `heartbeat`, `commit_hb`, `catch_up`). Stalled or blackholed
//! peers can never accumulate unbounded OS threads or in-flight RPCs.

use super::peers::{
    CatchUpTask, PeerReplicateResult, TlsPeerTransport, catch_up_peer, replicate_to_single_peer,
};
use crate::{
    config::ControllerPeerConfig, election_timing::VOTE_RPC_TIMEOUT, store::ControllerStore,
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, ReadIndexReply, ReadIndexRequest, VoteReply,
        VoteRequest,
    },
    replication::{ReplicaId, ReplicatedBatch},
};
use model::Result;
use parking_lot::{Condvar, Mutex};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const HEARTBEAT_RPC_TIMEOUT: Duration = Duration::from_millis(300);
const COMMIT_HEARTBEAT_RPC_TIMEOUT: Duration = Duration::from_millis(250);
const COMMIT_HEARTBEAT_MAX_STALENESS: Duration = Duration::from_secs(2);

struct VoteTask {
    req: VoteRequest,
    deadline: Instant,
    // Sync reply channel for blocking Raft RequestVote fan-out on OS threads.
    #[allow(clippy::disallowed_types)]
    tx: mpsc::SyncSender<(ReplicaId, Result<VoteReply>)>,
}

struct ReplicateTask {
    batch: Arc<ReplicatedBatch>,
    deadline: Instant,
    // Sync reply channel for blocking Raft log-replication quorum fan-out on OS threads.
    #[allow(clippy::disallowed_types)]
    tx: mpsc::SyncSender<(ReplicaId, PeerReplicateResult)>,
}

struct HeartbeatTask {
    hb: Arc<ConsensusHeartbeat>,
    deadline: Instant,
    // Sync reply channel for blocking Raft leader heartbeat quorum fan-out on OS threads.
    #[allow(clippy::disallowed_types)]
    tx: mpsc::SyncSender<(Arc<ControllerPeerConfig>, Result<ConsensusHeartbeatReply>)>,
}

struct CommitHeartbeatTask {
    hb: Arc<ConsensusHeartbeat>,
    deadline: Instant,
}

#[derive(Default)]
struct PeerMailbox {
    stopped: bool,
    vote: Option<VoteTask>,
    replicate: Option<ReplicateTask>,
    heartbeat: Option<HeartbeatTask>,
    commit_hb: Option<CommitHeartbeatTask>,
    catch_up: Option<CatchUpTask>,
}

impl PeerMailbox {
    fn clear_tasks(&mut self) {
        self.vote = None;
        self.replicate = None;
        self.heartbeat = None;
        self.commit_hb = None;
        self.catch_up = None;
    }

    fn has_work(&self) -> bool {
        self.vote.is_some()
            || self.replicate.is_some()
            || self.heartbeat.is_some()
            || self.commit_hb.is_some()
            || self.catch_up.is_some()
    }

    fn has_urgent_work_or_stopped(&self) -> bool {
        self.stopped || self.vote.is_some() || self.replicate.is_some() || self.heartbeat.is_some()
    }

    fn pop_next(&mut self) -> Option<PeerWork> {
        if let Some(task) = self.vote.take() {
            return Some(PeerWork::Vote(task));
        }
        if let Some(task) = self.replicate.take() {
            return Some(PeerWork::Replicate(task));
        }
        if let Some(task) = self.heartbeat.take() {
            return Some(PeerWork::Heartbeat(task));
        }
        if let Some(task) = self.commit_hb.take() {
            return Some(PeerWork::CommitHeartbeat(task));
        }
        self.catch_up.take().map(PeerWork::CatchUp)
    }
}

enum PeerWork {
    Vote(VoteTask),
    Replicate(ReplicateTask),
    Heartbeat(HeartbeatTask),
    CommitHeartbeat(CommitHeartbeatTask),
    CatchUp(CatchUpTask),
}

struct PeerShared {
    peer: Arc<ControllerPeerConfig>,
    transport: Arc<TlsPeerTransport>,
    store: Arc<ControllerStore>,
    mailbox: Mutex<PeerMailbox>,
    wake: Condvar,
}

struct PeerChannel {
    peer: Arc<ControllerPeerConfig>,
    shared: Arc<PeerShared>,
    started: AtomicBool,
    // Lock ordering: always acquire `worker` before `shared.mailbox` to prevent deadlocks.
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}

impl PeerChannel {
    fn new(
        peer: Arc<ControllerPeerConfig>,
        store: Arc<ControllerStore>,
        transport: Arc<TlsPeerTransport>,
    ) -> Self {
        let shared = Arc::new(PeerShared {
            peer: Arc::clone(&peer),
            transport,
            store,
            mailbox: Mutex::new(PeerMailbox::default()),
            wake: Condvar::new(),
        });
        Self {
            peer,
            shared,
            started: AtomicBool::new(false),
            worker: Mutex::new(None),
        }
    }

    fn enqueue(&self, insert: impl FnOnce(&mut PeerMailbox)) {
        {
            let mut mb = self.shared.mailbox.lock();
            if mb.stopped {
                return;
            }
            insert(&mut mb);
        }
        self.shared.wake.notify_one();
        self.ensure_started();
    }

    fn ensure_started(&self) {
        if self.started.load(Ordering::Acquire) {
            return;
        }
        let mut slot = self.worker.lock();
        if slot.is_some() || self.shared.mailbox.lock().stopped {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let name = format!("raft-peer-{}", self.peer.node_id);
        match thread::Builder::new().name(name).spawn(move || {
            peer_worker_loop(shared);
        }) {
            Ok(handle) => {
                *slot = Some(handle);
                self.started.store(true, Ordering::Release);
            }
            Err(err) => {
                model::log::error(
                    "gamja-controller",
                    "failed to spawn bounded consensus peer worker thread",
                    &[
                        model::log::Field::str("peer", &self.peer.node_id),
                        model::log::Field::display("error", &err),
                    ],
                );
                self.shared.mailbox.lock().clear_tasks();
            }
        }
    }

    fn stop_accepting(&self) {
        let mut mb = self.shared.mailbox.lock();
        mb.stopped = true;
        mb.clear_tasks();
        drop(mb);
        self.shared.wake.notify_all();
    }

    fn join_worker(&self) {
        let handle = {
            let mut slot = self.worker.lock();
            {
                let mut mb = self.shared.mailbox.lock();
                mb.stopped = true;
                mb.clear_tasks();
            }
            self.shared.wake.notify_all();
            slot.take()
        };
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

/// Fixed-capacity per-peer RPC dispatcher for Raft votes, heartbeats, replication, and catch-up.
pub(super) struct PeerRpcDispatcher {
    peers: Vec<PeerChannel>,
}

impl PeerRpcDispatcher {
    pub(super) fn new(
        peers: &[Arc<ControllerPeerConfig>],
        store: Arc<ControllerStore>,
        transport: Arc<TlsPeerTransport>,
    ) -> Self {
        let channels = peers
            .iter()
            .map(|peer| {
                PeerChannel::new(Arc::clone(peer), Arc::clone(&store), Arc::clone(&transport))
            })
            .collect();
        Self { peers: channels }
    }

    /// Use the configured peer's cached transport without occupying its Raft mailbox.
    pub(super) fn request_read_index(
        &self,
        leader: ReplicaId,
        req: &ReadIndexRequest,
        timeout: Duration,
    ) -> Result<ReadIndexReply> {
        let channel = self
            .peers
            .iter()
            .find(|ch| ch.peer.replica_id == leader)
            .ok_or_else(|| {
                model::Error::resource_exhausted("ReadIndex leader is not a configured peer")
            })?;
        channel
            .shared
            .transport
            .read_index(&channel.peer, req, timeout)
    }

    pub(super) fn dispatch_vote(
        &self,
        req: VoteRequest,
        deadline: Instant,
    ) -> mpsc::Receiver<(ReplicaId, Result<VoteReply>)> {
        // Bounded fan-out reply channel for OS-thread Raft RequestVote RPCs (1 reply per peer).
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(self.peers.len().max(1));
        for ch in &self.peers {
            let tx = tx.clone();
            ch.enqueue(|mb| {
                mb.vote = Some(VoteTask { req, deadline, tx });
            });
        }
        rx
    }

    pub(super) fn dispatch_heartbeat(
        &self,
        hb: Arc<ConsensusHeartbeat>,
        deadline: Instant,
    ) -> mpsc::Receiver<(Arc<ControllerPeerConfig>, Result<ConsensusHeartbeatReply>)> {
        // Bounded fan-out reply channel for OS-thread Raft leader heartbeats (1 reply per peer).
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(self.peers.len().max(1));
        for ch in &self.peers {
            let tx = tx.clone();
            let hb = Arc::clone(&hb);
            ch.enqueue(|mb| {
                mb.heartbeat = Some(HeartbeatTask { hb, deadline, tx });
            });
        }
        rx
    }

    pub(super) fn dispatch_commit_heartbeat(&self, hb: Arc<ConsensusHeartbeat>) {
        let deadline = Instant::now() + COMMIT_HEARTBEAT_MAX_STALENESS;
        for ch in &self.peers {
            let hb = Arc::clone(&hb);
            ch.enqueue(|mb| {
                let replace = match &mb.commit_hb {
                    Some(existing) => {
                        (hb.term.0, hb.leader_commit)
                            >= (existing.hb.term.0, existing.hb.leader_commit)
                    }
                    None => true,
                };
                if replace {
                    mb.commit_hb = Some(CommitHeartbeatTask { hb, deadline });
                }
            });
        }
    }

    pub(super) fn dispatch_replicate(
        &self,
        batch: Arc<ReplicatedBatch>,
        deadline: Instant,
    ) -> mpsc::Receiver<(ReplicaId, PeerReplicateResult)> {
        // Bounded fan-out reply channel for OS-thread Raft peer replication (1 reply per peer).
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(self.peers.len().max(1));
        for ch in &self.peers {
            let tx = tx.clone();
            let batch = Arc::clone(&batch);
            ch.enqueue(|mb| {
                mb.replicate = Some(ReplicateTask {
                    batch,
                    deadline,
                    tx,
                });
            });
        }
        rx
    }

    pub(super) fn dispatch_catch_up(&self, peer_id: ReplicaId, task: CatchUpTask) {
        if let Some(ch) = self.peers.iter().find(|ch| ch.peer.replica_id == peer_id) {
            ch.enqueue(|mb| {
                mb.catch_up = Some(task);
            });
        }
    }

    /// Stop accepting new peer RPCs and drop queued waiters immediately so callers wake promptly.
    pub(super) fn stop_accepting(&self) {
        for ch in &self.peers {
            ch.stop_accepting();
        }
    }

    /// Join every spawned per-peer worker thread cleanly.
    pub(super) fn join_workers(&self) {
        for ch in &self.peers {
            ch.join_worker();
        }
    }
}

fn peer_worker_loop(shared: Arc<PeerShared>) {
    loop {
        let work = {
            let mut mb = shared.mailbox.lock();
            while !mb.stopped && !mb.has_work() {
                shared.wake.wait(&mut mb);
            }
            if mb.stopped {
                return;
            }
            let Some(work) = mb.pop_next() else {
                continue;
            };
            work
        };

        execute_peer_work(&shared, work);
    }
}

fn execute_peer_work(shared: &PeerShared, work: PeerWork) {
    match work {
        PeerWork::Vote(task) => {
            let rem = task.deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return;
            }
            let reply =
                shared
                    .transport
                    .request_vote(&shared.peer, &task.req, VOTE_RPC_TIMEOUT.min(rem));
            let _ = task.tx.try_send((shared.peer.replica_id, reply));
        }
        PeerWork::Replicate(task) => {
            if Instant::now() >= task.deadline {
                return;
            }
            let res = replicate_to_single_peer(
                &shared.peer,
                shared.transport.as_ref(),
                &shared.store,
                &task.batch,
                task.deadline,
            );
            let _ = task.tx.try_send((shared.peer.replica_id, res));
        }
        PeerWork::Heartbeat(task) => {
            let rem = task.deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return;
            }
            let res =
                shared
                    .transport
                    .heartbeat(&shared.peer, &task.hb, HEARTBEAT_RPC_TIMEOUT.min(rem));
            let _ = task.tx.try_send((Arc::clone(&shared.peer), res));
        }
        PeerWork::CommitHeartbeat(task) => {
            if Instant::now() >= task.deadline {
                return;
            }
            let _ =
                shared
                    .transport
                    .heartbeat(&shared.peer, &task.hb, COMMIT_HEARTBEAT_RPC_TIMEOUT);
        }
        PeerWork::CatchUp(task) => {
            let should_yield = || shared.mailbox.lock().has_urgent_work_or_stopped();
            catch_up_peer(
                &shared.peer,
                shared.transport.as_ref(),
                &shared.store,
                &task,
                &should_yield,
            );
        }
    }
}
