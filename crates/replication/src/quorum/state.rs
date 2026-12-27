//! Shared synchronization primitives, vote tracking, bounded peer queues, and lifecycle state.

use super::MAX_PEER_QUEUE;
use crate::{ReplState, ReplicatedLog};
use contracts::replication::{
    AuthorityTerm, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, ReadFenceRequest, ReplicaGroupId, ReplicaId,
    ReplicatedBatch,
};
use model::{OrderedMutex, lock_order};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fences for quorum votes/queues.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) const LIFECYCLE_LOCK_LEVEL: u8 = 7;
pub(super) const CURSOR_LOCK_LEVEL: u8 = 8;

pub(super) struct VoteState {
    #[cfg(any(test, feature = "test-diagnostics"))]
    pub(super) context: crate::trace::Context,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    lock: Mutex<Votes>,
    changed: Condvar,
    poisoned: AtomicBool,
}

struct Votes {
    successes: usize,
    in_flight: usize,
    stale_term: Option<AuthorityTerm>,
}

impl VoteState {
    pub(super) fn new(peer_count: usize) -> Arc<Self> {
        Arc::new(Self {
            #[cfg(any(test, feature = "test-diagnostics"))]
            context: crate::trace::current(),
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            lock: Mutex::new(Votes {
                successes: 1, // Local Primary is already counted (durable or active).
                in_flight: peer_count,
                stale_term: None,
            }),
            changed: Condvar::new(),
            poisoned: AtomicBool::new(false),
        })
    }

    pub(super) fn record_success(&self) {
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            self.changed.notify_all();
            return;
        };
        guard.successes += 1;
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn record_failure(&self) {
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            self.changed.notify_all();
            return;
        };
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn record_stale_term(&self, current_term: AuthorityTerm) {
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            self.changed.notify_all();
            return;
        };
        guard.stale_term = Some(match guard.stale_term {
            Some(prev) => prev.max(current_term),
            None => current_term,
        });
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn wait(&self, quorum: usize, timeout: Duration) -> VoteOutcome {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            return VoteOutcome::Poisoned;
        };
        loop {
            if self.poisoned.load(Ordering::Acquire) {
                return VoteOutcome::Poisoned;
            }
            if let Some(term) = guard.stale_term {
                return VoteOutcome::StaleTerm(term);
            }
            if guard.successes >= quorum {
                return VoteOutcome::QuorumReached;
            }
            if guard.successes + guard.in_flight < quorum {
                return VoteOutcome::QuorumLost;
            }
            let now = Instant::now();
            if now >= deadline {
                return VoteOutcome::TimedOut;
            }
            let Ok((next, _)) = self
                .changed
                .wait_timeout(guard, deadline.saturating_duration_since(now))
            else {
                self.poisoned.store(true, Ordering::Release);
                return VoteOutcome::Poisoned;
            };
            guard = next;
        }
    }
}

pub(super) enum VoteOutcome {
    QuorumReached,
    StaleTerm(AuthorityTerm),
    QuorumLost,
    TimedOut,
    Poisoned,
}

pub(super) enum PeerCommand {
    Replicate {
        batch: Arc<ReplicatedBatch>,
        votes: Arc<VoteState>,
    },
    ReadFence {
        request: ReadFenceRequest,
        votes: Arc<VoteState>,
    },
    Barrier(Arc<BarrierState>),
    Shutdown,
}

pub(super) struct BarrierState {
    #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar for barrier rendezvous.
    remaining: Mutex<usize>,
    done: Condvar,
}

impl BarrierState {
    pub(super) fn new(count: usize) -> Arc<Self> {
        Arc::new(Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar for barrier rendezvous.
            remaining: Mutex::new(count),
            done: Condvar::new(),
        })
    }

    pub(super) fn arrive(&self) {
        let Ok(mut guard) = self.remaining.lock() else {
            self.done.notify_all();
            return;
        };
        *guard = guard.saturating_sub(1);
        if *guard == 0 {
            self.done.notify_all();
        }
    }

    pub(super) fn wait_until(&self, deadline: Instant) {
        let Ok(mut guard) = self.remaining.lock() else {
            return;
        };
        while *guard > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let Ok((next, _)) = self
                .done
                .wait_timeout(guard, deadline.saturating_duration_since(now))
            else {
                break;
            };
            guard = next;
        }
    }
}

pub(super) struct LifecycleState {
    pub(super) draining: bool,
    pub(super) in_flight: usize,
}

/// RAII guard keeping [`super::QuorumCoordinator::planned_step_down`] waiting until an admitted batch settles.
pub struct BatchGuard {
    pub(super) shared: Arc<SharedState>,
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        let Ok(mut guard) = self.shared.lifecycle.state.lock() else {
            self.shared.fence_poisoned();
            self.shared.lifecycle.changed.notify_all();
            return;
        };
        guard.in_flight = guard.in_flight.saturating_sub(1);
        if guard.in_flight == 0 {
            self.shared.lifecycle.changed.notify_all();
        }
    }
}

struct PeerCommands {
    items: VecDeque<PeerCommand>,
    appending: bool,
    fencing: bool,
}

pub(super) struct PeerQueue {
    #[cfg(any(test, feature = "test-diagnostics"))]
    replica: ReplicaId,
    #[cfg(any(test, feature = "test-diagnostics"))]
    queued: parking_lot::Mutex<VecDeque<crate::trace::Span>>,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    items: Mutex<PeerCommands>,
    ready: Condvar,
    closed: AtomicBool,
}

impl PeerQueue {
    pub(super) fn new(
        #[cfg(any(test, feature = "test-diagnostics"))] replica: ReplicaId,
    ) -> Arc<Self> {
        Arc::new(Self {
            #[cfg(any(test, feature = "test-diagnostics"))]
            replica,
            #[cfg(any(test, feature = "test-diagnostics"))]
            queued: parking_lot::Mutex::default(),
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            items: Mutex::new(PeerCommands {
                items: VecDeque::with_capacity(MAX_PEER_QUEUE),
                appending: false,
                fencing: false,
            }),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
        })
    }

    pub(super) fn try_push(&self, command: PeerCommand) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut state) = self.items.lock() else {
            self.closed.store(true, Ordering::Release);
            return false;
        };
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let queue = &mut state.items;
        if queue.len() >= MAX_PEER_QUEUE {
            return false;
        }
        #[cfg(any(test, feature = "test-diagnostics"))]
        if let PeerCommand::Replicate { votes, .. } | PeerCommand::ReadFence { votes, .. } =
            &command
        {
            self.queued.lock().push_back(crate::trace::start_for(
                crate::trace::Stage::Queue,
                crate::trace::Context {
                    peer: self.replica.0,
                    ..votes.context
                },
            ));
        }
        queue.push_back(command);
        self.ready.notify_all();
        true
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let Ok(mut state) = self.items.lock() else {
            self.ready.notify_all();
            return;
        };
        let queue = &mut state.items;
        #[cfg(any(test, feature = "test-diagnostics"))]
        self.queued.lock().clear();
        // Both workers observe closed before taking any more work.
        while let Some(cmd) = queue.pop_front() {
            match cmd {
                PeerCommand::Replicate { votes, .. } | PeerCommand::ReadFence { votes, .. } => {
                    votes.record_failure()
                }
                PeerCommand::Barrier(barrier) => barrier.arrive(),
                PeerCommand::Shutdown => {}
            }
        }
        self.ready.notify_all();
    }

    // A fence starts after the preceding appends. Later appends may run during its
    // RPC, but neither worker can pass the final handoff barrier.
    pub(super) fn pop_blocking(&self, fence: bool) -> PeerCommand {
        let Ok(mut state) = self.items.lock() else {
            self.closed.store(true, Ordering::Release);
            self.ready.notify_all();
            return PeerCommand::Shutdown;
        };
        if fence {
            state.fencing = false;
        } else {
            state.appending = false;
        }
        self.ready.notify_all();
        loop {
            if self.is_closed() {
                return PeerCommand::Shutdown;
            }
            let position = if fence {
                (!state.appending
                    && matches!(
                        state.items.front(),
                        Some(PeerCommand::ReadFence { .. } | PeerCommand::Barrier(_))
                    ))
                .then_some(0)
            } else {
                state
                    .items
                    .iter()
                    .take_while(|cmd| {
                        state.fencing && matches!(cmd, PeerCommand::ReadFence { .. })
                            || matches!(cmd, PeerCommand::Replicate { .. })
                    })
                    .position(|cmd| matches!(cmd, PeerCommand::Replicate { .. }))
            };
            if let Some(i) = position
                && let Some(cmd) = state.items.remove(i)
            {
                if fence {
                    state.fencing = true;
                    self.ready.notify_all();
                } else {
                    state.appending = true;
                }
                #[cfg(any(test, feature = "test-diagnostics"))]
                if !matches!(cmd, PeerCommand::Barrier(_)) {
                    self.queued.lock().remove(i);
                }
                return cmd;
            }
            let Ok(next) = self.ready.wait(state) else {
                self.closed.store(true, Ordering::Release);
                self.ready.notify_all();
                return PeerCommand::Shutdown;
            };
            state = next;
        }
    }

    pub(super) fn drain_contiguous_replicates(
        &self,
        first: &ReplicatedBatch,
    ) -> Vec<(Arc<ReplicatedBatch>, Arc<VoteState>)> {
        let mut drained = Vec::new();
        let Ok(mut state) = self.items.lock() else {
            return drained;
        };
        let queue = &mut state.items;
        let mut cur_tail = first.last_order();
        let mut cur_entries = first.entries.len();
        let mut cur_bytes: usize = first.total_payload_bytes();

        while let Some(PeerCommand::Replicate { batch, .. }) = queue.front() {
            let next_bytes: usize = batch.total_payload_bytes();
            let can_merge = batch.group == first.group
                && batch.term == first.term
                && batch.leader == first.leader
                && batch.entry_term == first.entry_term
                && batch.prev_term == first.entry_term
                && batch.prev_order == cur_tail
                && cur_entries.saturating_add(batch.entries.len()) <= MAX_BATCH_ENTRIES
                && cur_bytes.saturating_add(next_bytes) <= MAX_BATCH_BYTES;
            if !can_merge {
                break;
            }
            let Some(PeerCommand::Replicate { batch, votes }) = queue.pop_front() else {
                break;
            };
            #[cfg(any(test, feature = "test-diagnostics"))]
            self.queued.lock().pop_front();
            cur_tail = batch.last_order();
            cur_entries += batch.entries.len();
            cur_bytes += next_bytes;
            drained.push((batch, votes));
        }
        drained
    }
}

pub(super) struct PeerTrack {
    pub(super) replica: ReplicaId,
    pub(super) node: String,
    pub(super) reachable: AtomicBool,
    pub(super) durable_order: AtomicU64,
    pub(super) queue: Arc<PeerQueue>,
}

pub(super) struct QuorumIdentity {
    pub(super) group: ReplicaGroupId,
    pub(super) replica: ReplicaId,
    pub(super) term: AuthorityTerm,
    pub(super) quorum: usize,
    pub(super) rpc_timeout: Duration,
}

pub(super) struct QuorumStorage {
    pub(super) state: Arc<ReplState>,
    pub(super) log: Arc<ReplicatedLog>,
}

pub(super) struct QuorumProgress {
    pub(super) current_term: AtomicU64,
    pub(super) committed_order: AtomicU64,
    pub(super) stepped_down: AtomicBool,
    pub(super) fenced: AtomicBool,
}

pub(super) struct QuorumLifecycle {
    pub(super) state: OrderedMutex<LIFECYCLE_LOCK_LEVEL, LifecycleState>,
    pub(super) changed: Condvar,
    pub(super) last_cursor: OrderedMutex<CURSOR_LOCK_LEVEL, (u64, AuthorityTerm)>,
}

pub(super) struct SharedState {
    pub(super) identity: QuorumIdentity,
    pub(super) storage: QuorumStorage,
    pub(super) progress: QuorumProgress,
    pub(super) lifecycle: QuorumLifecycle,
    pub(super) peers: Vec<Arc<PeerTrack>>,
}

impl SharedState {
    pub(super) fn fence_poisoned(&self) {
        self.progress.fenced.store(true, Ordering::Release);
        self.progress.stepped_down.store(true, Ordering::Release);
    }

    pub(super) fn handle_stale_term(&self, higher_term: AuthorityTerm) {
        if higher_term <= self.identity.term {
            return;
        }
        self.progress.stepped_down.store(true, Ordering::Release);
        self.progress
            .current_term
            .fetch_max(higher_term.get(), Ordering::AcqRel);
        if self.storage.state.advance_term(higher_term).is_err() {
            self.fence_poisoned();
        }
    }

    pub(super) fn is_deposed(&self) -> bool {
        self.progress.fenced.load(Ordering::Acquire)
            || self.progress.stepped_down.load(Ordering::Acquire)
            || self.progress.current_term.load(Ordering::Acquire) > self.identity.term.get()
    }

    pub(super) fn is_draining(&self) -> bool {
        let Ok(guard) = self.lifecycle.state.lock() else {
            self.fence_poisoned();
            return true;
        };
        guard.draining
    }

    pub(super) fn wait_lifecycle_timeout<'a>(
        &self,
        guard: model::OrderedMutexGuard<'a, LIFECYCLE_LOCK_LEVEL, LifecycleState>,
        timeout: Duration,
    ) -> std::sync::LockResult<(
        model::OrderedMutexGuard<'a, LIFECYCLE_LOCK_LEVEL, LifecycleState>,
        std::sync::WaitTimeoutResult,
    )> {
        lock_order::wait_timeout(&self.lifecycle.changed, guard, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{create_store, grp_id, real_log, rep_id};
    use crate::{QuorumConfig, QuorumCoordinator};
    use model::Error;
    use std::thread;
    use volume::Limits;

    #[test]
    fn quorum_lifecycle_lock_poison_fences_fail_closed() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "quorum-poison.img", 64 << 20, Limits::default())?;
        let state = Arc::new(ReplState::new(store.clone()));
        let (_journal, log) = real_log(&dir.path().join("catchup"), store, grp_id(1), rep_id(2))?;
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(grp_id(1), rep_id(2), AuthorityTerm(1)),
            vec![],
            state,
            log,
        )?;
        let shared = coord.shared_for_test().clone();
        assert!(
            thread::spawn(move || {
                let _guard = shared.lifecycle.state.lock().unwrap();
                panic!("poison");
            })
            .join()
            .is_err()
        );
        assert!(matches!(
            coord.begin_batch_guard(),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(
            coord.is_stepped_down()
                && coord
                    .shared_for_test()
                    .progress
                    .fenced
                    .load(Ordering::Acquire)
        );
        assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));
        Ok(())
    }

    #[test]
    fn handle_stale_term_fences_fail_closed_when_advance_term_fails() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "quorum-stale-term-err.img",
            64 << 20,
            Limits::default(),
        )?;
        let state = Arc::new(ReplState::new(store.clone()));
        let (_journal, log) = real_log(
            &dir.path().join("catchup"),
            store.clone(),
            grp_id(1),
            rep_id(2),
        )?;
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(grp_id(1), rep_id(2), AuthorityTerm(1)),
            vec![],
            state,
            log,
        )?;
        let shared = coord.shared_for_test();
        assert!(!shared.progress.fenced.load(Ordering::Acquire));

        // Remove persisted replication metadata so `ReplState::advance_term` returns `Err`.
        store.transaction(|tx| {
            tx.delete(crate::META_KEY)?;
            Ok(())
        })?;

        shared.handle_stale_term(AuthorityTerm(5));

        assert!(
            shared.progress.fenced.load(Ordering::Acquire),
            "failed advance_term must fence coordinator fail-closed immediately"
        );
        assert!(shared.progress.stepped_down.load(Ordering::Acquire));
        assert_eq!(shared.progress.current_term.load(Ordering::Acquire), 5);
        assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));
        Ok(())
    }
}
