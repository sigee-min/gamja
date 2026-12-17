//! Canonical execution and admission controller for controller Raft consensus.
//!
//! Separates inbound Raft consensus progress (`vote`, `heartbeat`, `replicate`) onto a
//! dedicated bounded worker lane so waiting linearizable `ReadIndex` calls or saturated
//! HTTP blocking workers can never starve the consensus RPCs they depend on. Also bounds
//! concurrently admitted linearizable reads independently of the Raft progress lane.

use super::ProposeError;
use gateway_kit::{ShutdownSignal, SupervisedWorker};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::sync::oneshot;

/// Dedicated worker threads reserved exclusively for inbound Raft consensus progress
/// (`vote`, `heartbeat`, `replicate`), isolated from Tokio's `spawn_blocking` pool.
pub(crate) const CONSENSUS_PROGRESS_WORKERS: usize = 4;

/// Maximum queued inbound consensus progress tasks before failing fast with `503`.
pub(crate) const CONSENSUS_PROGRESS_QUEUE_CAP: usize = 64;

/// Maximum concurrently admitted linearizable `ReadIndex` waits per controller node.
/// Bounded independently of the Raft progress lane and strictly below
/// [`CONTROLLER_API_BLOCKING_WORKERS`] so excess reads fail fast without starving
/// non-read API routes.
pub(crate) const DEFAULT_MAX_LINEARIZABLE_READS: usize = 12;

/// Tokio blocking workers for non-consensus controller HTTP routes.
/// Strictly greater than [`DEFAULT_MAX_LINEARIZABLE_READS`] so excess linearizable
/// reads are rejected immediately and non-read API handlers retain headroom.
pub(crate) const CONTROLLER_API_BLOCKING_WORKERS: usize = 16;

const _: () = assert!(CONTROLLER_API_BLOCKING_WORKERS > DEFAULT_MAX_LINEARIZABLE_READS);

type ProgressTask = Box<dyn FnOnce() + Send + 'static>;

/// Failure returned when a consensus progress task cannot run to completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsensusExecError {
    /// Rejected before execution began (executor stopped or queue saturated) -> `503`.
    Unavailable(&'static str),
    /// Worker panicked or dropped the reply channel after starting -> `500 OutcomeUnknown`.
    WorkerFailed(&'static str),
}

/// RAII admission permit for a waiting linearizable `ReadIndex` operation.
pub(super) struct LinearizableReadPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for LinearizableReadPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct ProgressQueue {
    stopped: bool,
    tasks: VecDeque<ProgressTask>,
}

struct ProgressShared {
    queue: Mutex<ProgressQueue>,
    wake: Condvar,
}

/// Single canonical owner of consensus-progress execution capacity and linearizable
/// read admission for a [`super::ConsensusEngine`].
pub(super) struct ConsensusExecutor {
    node_id: String,
    shared: Arc<ProgressShared>,
    shutdown_signal: ShutdownSignal,
    started: AtomicBool,
    // Lock ordering: never acquire `workers` while holding `shared.queue`.
    workers: Mutex<Vec<SupervisedWorker>>,
    active_linearizable_reads: Arc<AtomicUsize>,
    max_linearizable_reads: usize,
}

impl ConsensusExecutor {
    pub(super) fn new(node_id: String, max_linearizable_reads: usize) -> Self {
        Self {
            node_id,
            shared: Arc::new(ProgressShared {
                queue: Mutex::new(ProgressQueue::default()),
                wake: Condvar::new(),
            }),
            shutdown_signal: ShutdownSignal::new(),
            started: AtomicBool::new(false),
            workers: Mutex::new(Vec::new()),
            active_linearizable_reads: Arc::new(AtomicUsize::new(0)),
            max_linearizable_reads: max_linearizable_reads.max(1),
        }
    }

    pub(super) fn try_acquire_linearizable_read(
        &self,
    ) -> Result<LinearizableReadPermit, ProposeError> {
        let mut current = self.active_linearizable_reads.load(Ordering::Acquire);
        loop {
            if current >= self.max_linearizable_reads {
                return Err(ProposeError::NoQuorum(
                    "controller linearizable read admission limit reached".into(),
                ));
            }
            match self.active_linearizable_reads.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(LinearizableReadPermit {
                        active: Arc::clone(&self.active_linearizable_reads),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    pub(super) async fn run_consensus_progress<T, F>(
        &self,
        worker_label: &'static str,
        task: F,
    ) -> Result<T, ConsensusExecError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.ensure_workers_started()?;
        let (tx, rx) = oneshot::channel();
        let job: ProgressTask = Box::new(move || {
            let _ = tx.send(task());
        });
        {
            let mut queue = self.shared.queue.lock();
            if queue.stopped {
                return Err(ConsensusExecError::Unavailable(
                    "controller consensus executor stopped",
                ));
            }
            if queue.tasks.len() >= CONSENSUS_PROGRESS_QUEUE_CAP {
                return Err(ConsensusExecError::Unavailable(
                    "controller consensus progress queue full",
                ));
            }
            queue.tasks.push_back(job);
            self.shared.wake.notify_one();
        }
        rx.await
            .map_err(|_| ConsensusExecError::WorkerFailed(worker_label))
    }

    fn ensure_workers_started(&self) -> Result<(), ConsensusExecError> {
        self.ensure_workers_started_with(|idx| self.spawn_progress_worker(idx))
    }

    fn ensure_workers_started_with(
        &self,
        mut spawn: impl FnMut(usize) -> model::Result<SupervisedWorker>,
    ) -> Result<(), ConsensusExecError> {
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut workers = self.workers.lock();
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.shared.queue.lock().stopped {
            return Err(ConsensusExecError::Unavailable(
                "controller consensus executor stopped",
            ));
        }
        // Successful spawns already own their slots, even if a later spawn fails.
        // Resume from the first missing slot on retry, under the same workers lock.
        for idx in workers.len()..CONSENSUS_PROGRESS_WORKERS {
            let worker = spawn(idx).map_err(|_| {
                ConsensusExecError::Unavailable("failed to spawn consensus progress worker")
            })?;
            workers.push(worker);
        }
        self.started.store(true, Ordering::Release);
        Ok(())
    }

    fn spawn_progress_worker(&self, idx: usize) -> model::Result<SupervisedWorker> {
        let shared = Arc::clone(&self.shared);
        let name = format!("gamja-ctrl-cons-{}-{idx}", self.node_id);
        SupervisedWorker::spawn_with_signal(name, self.shutdown_signal.clone(), move |_signal| {
            progress_worker_loop(&shared);
            Ok(())
        })
    }

    pub(super) fn shutdown(&self) {
        self.shutdown_signal.notify_shutdown();
        {
            let mut queue = self.shared.queue.lock();
            queue.stopped = true;
            queue.tasks.clear();
            self.shared.wake.notify_all();
        }
        let workers: Vec<_> = {
            let mut guard = self.workers.lock();
            std::mem::take(&mut *guard)
        };
        for worker in workers {
            let _ = worker.shutdown();
        }
    }

}

impl Drop for ConsensusExecutor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn progress_worker_loop(shared: &ProgressShared) {
    loop {
        let task = {
            let mut queue = shared.queue.lock();
            while !queue.stopped && queue.tasks.is_empty() {
                shared.wake.wait(&mut queue);
            }
            if queue.stopped {
                return;
            }
            queue.tasks.pop_front()
        };
        if let Some(task) = task {
            // Isolate panics to the individual task so a panicked RPC cannot kill
            // a reserved consensus worker thread; the dropped oneshot reports
            // `ConsensusExecError::WorkerFailed`.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task));
        }
    }
}

