//! Node-wide journal slots independent of any Store's write and recovery state.
mod trace;
use super::{
    Admission, Inner, Kind, LOCK_LEVEL_ADMISSION, Permit, Store, fenced, lock_error,
    queue::{CommitQueue, CommitQueueStats},
};
use crate::{
    Error, Result,
    budget::{Class as BudgetClass, MemoryLease},
};
use model::OrderedMutexGuard;
use parking_lot::{Condvar, Mutex};
use std::{
    mem::size_of,
    sync::{Arc, Weak, atomic::Ordering},
    time::{Duration, Instant},
};

const SLOTS: usize = 2;

/// One node-wide limit shared by separate local owners. Its budget lease owns no Store.
pub struct NodeJournalAdmission {
    state: Mutex<State>,
    max_waiters: usize,
    timeout: Duration,
}

struct JournalWaiter {
    // Identify the owner without retaining the Store that holds the coordinator.
    owner: Weak<Inner>,
    ready: Condvar,
}

struct State {
    appends: usize,
    waiters: usize,
    queue: CommitQueue<Arc<JournalWaiter>>,
    history: Option<Box<trace::History>>,
}

impl State {
    fn notify_next(&mut self) {
        if self.waiters != 0
            && self.appends < SLOTS
            && let Some((_, waiter)) = self.queue.next()
        {
            // Each grant selects the next class. Leave any second slot for that handoff.
            waiter.ready.notify_one();
        }
    }
}

impl NodeJournalAdmission {
    fn admit(self: &Arc<Self>, store: &Store, timeout: Duration) -> Result<NodeJournalPermit> {
        let class = model::io::current();
        let mut state = self.state.lock();
        let mut capture = None;
        if state.appends < SLOTS && state.waiters == 0 {
            state.queue.start(class);
            state.appends += 1;
        } else {
            let waiting = state.waiters;
            if timeout.is_zero() {
                return Err(Error::ResourceExhausted(
                    "shard append limit reached".into(),
                ));
            }
            let waiter = store.register_journal_waiter()?;
            let signal = Arc::new(JournalWaiter {
                owner: Arc::downgrade(&store.inner),
                ready: Condvar::new(),
            });
            let ticket = state.queue.push_waiter(
                class,
                waiting,
                self.max_waiters,
                "journal append waiter limit reached",
                signal.clone(),
            )?;
            state.waiters += 1;
            let initial = state.history.as_ref().map(|history| history.snapshot());
            let start = Instant::now();
            let deadline = start + timeout;
            let mut expired = false;
            let result = loop {
                // Only the requesting owner can cancel its wait.
                if let Err(error) = store.journal_state() {
                    break Err(error);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    expired = true;
                    break Err(Error::ResourceExhausted(
                        "journal append wait timed out".into(),
                    ));
                }
                if state.appends < SLOTS && state.queue.is_next(ticket) {
                    break Ok(());
                }
                // Enqueue, check eligibility, and park under the same lock used for signaling.
                let _waited = signal.ready.wait_for(&mut state, remaining);
            };
            state.waiters -= 1;
            let waited = start.elapsed();
            let eligible = result.is_ok() || (state.appends < SLOTS && state.queue.is_next(ticket));
            if let Some(initial) = initial
                && (expired || waited >= Duration::from_millis(2))
                && let Some(history) = state.history.as_mut()
            {
                capture = history
                    .capture(initial, expired)
                    .map(|capture| capture.for_waiter(class, waited, eligible, result.is_ok()));
            }
            state.queue.finish(ticket, waited, result.is_ok());
            drop(signal);
            drop(waiter);
            if result.is_ok() {
                state.appends += 1;
            }
            if eligible {
                state.notify_next();
            }
            if model::io::trace::enabled()
                && let Some(trace) = model::io::trace::current()
            {
                trace.elapsed(model::io::trace::Stage::JournalQueue, waited);
            }
            if let Err(error) = result {
                drop(state);
                if let Some(capture) = capture {
                    capture.emit();
                }
                return Err(error);
            }
        }
        let traced_slot = state
            .history
            .as_mut()
            .and_then(|history| history.start(class, capture));
        Ok(NodeJournalPermit {
            node: self.clone(),
            traced_slot,
        })
    }

    pub(super) fn notify_owner_waiters(&self, owner: &Inner) {
        let state = self.state.lock();
        for waiter in state.queue.waiters() {
            if std::ptr::eq(waiter.owner.as_ptr(), owner) {
                waiter.ready.notify_one();
            }
        }
    }

    fn stats(&self) -> CommitQueueStats {
        if self.timeout.is_zero() {
            return CommitQueueStats::default();
        }
        let state = self.state.lock();
        state.queue.snapshot(state.waiters)
    }
}

pub(super) struct NodeJournalPermit {
    node: Arc<NodeJournalAdmission>,
    traced_slot: Option<u8>,
}

impl Drop for NodeJournalPermit {
    fn drop(&mut self) {
        let mut state = self.node.state.lock();
        let capture = self
            .traced_slot
            .and_then(|slot| state.history.as_mut()?.release(slot));
        state.appends -= 1;
        state.notify_next();
        drop(state);
        if let Some(capture) = capture {
            capture.emit();
        }
    }
}

struct LocalWaiter<'a> {
    store: &'a Store,
    _memory: MemoryLease,
}

impl Drop for LocalWaiter<'_> {
    fn drop(&mut self) {
        let Ok(mut admission) = self.store.inner.lock_admission() else {
            self.store.inner.changed.notify_all();
            return;
        };
        admission.journal_waiters -= 1;
        if admission.is_closed() {
            self.store.inner.changed.notify_all();
        }
    }
}

impl Store {
    /// Reserve the fixed coordinator storage from this owner's budget. Zero timeout disables raw append waits.
    pub fn create_node_journal_admission(
        &self,
        max_waiters: usize,
        timeout: Duration,
    ) -> Result<Arc<NodeJournalAdmission>> {
        if max_waiters > 1024 || timeout > Duration::from_secs(2) {
            return Err(Error::InvalidArgument(
                "invalid node journal admission limits".into(),
            ));
        }
        let tracing = model::io::trace::enabled();
        let history_bytes = if tracing {
            size_of::<trace::History>()
        } else {
            0
        };
        let memory = self.reserve_memory(
            size_of::<NodeJournalAdmission>() + 2 * size_of::<usize>() + history_bytes,
        )?;
        Ok(Arc::new(NodeJournalAdmission {
            state: Mutex::new(State {
                appends: 0,
                waiters: 0,
                queue: CommitQueue::new(memory),
                history: tracing.then(|| Box::new(trace::History::default())),
            }),
            max_waiters,
            timeout,
        }))
    }

    /// Bind before serving this owner.
    pub fn attach_node_journal_admission(&self, node: Arc<NodeJournalAdmission>) -> Result<()> {
        let state = self.journal_state()?;
        if state.journal_appends != 0 || state.journal_waiters != 0 {
            return Err(Error::Conflict("journal admission already in use".into()));
        }
        self.inner
            .journal
            .node_admission
            .set(node)
            .map_err(|_| Error::Conflict("journal admission is already configured".into()))
    }

    /// Borrow the shared node-wide journal admission coordinator attached to this `Store`, if any.
    pub fn node_journal_admission(&self) -> Option<&Arc<NodeJournalAdmission>> {
        self.inner.journal.node_admission.get()
    }

    /// Limit journal actors in a partitioned node without growing the two-slot envelope.
    pub fn limit_journal_slots(&self, appends: usize) -> Result<()> {
        if !(1..=SLOTS).contains(&appends) {
            return Err(Error::InvalidArgument("invalid journal slot limits".into()));
        }
        let mut state = self.journal_state()?;
        if state.journal_appends != 0 || state.journal_waiters != 0 || state.journal_slots.is_some()
        {
            return Err(Error::Conflict("journal slot limits already in use".into()));
        }
        state.journal_slots = Some(appends);
        Ok(())
    }

    pub(crate) fn admit_journal(&self) -> Result<Permit> {
        let mut local = self.journal_state()?;
        if local.journal_queue.is_some() {
            return Err(Error::ResourceExhausted(
                "shard append limit reached".into(),
            ));
        }
        let Some(node) = self.inner.journal.node_admission.get() else {
            local.reserve_journal()?;
            return Ok(Permit::new(self.inner.clone(), Kind::Journal));
        };
        // A stricter owner-local cap still rejects independently of the node queue.
        if local.journal_slots.is_some_and(|slots| slots < SLOTS) {
            local.check_journal_capacity()?;
        }
        drop(local);

        let shared = node.admit(self, node.timeout)?;
        self.journal_state()?.reserve_journal()?;
        let mut permit = Permit::new(self.inner.clone(), Kind::Journal);
        permit.shared = Some(shared);
        Ok(permit)
    }

    pub(crate) fn admit_certified_journal(&self) -> Result<Permit> {
        let end = Instant::now() + Duration::from_secs(2);
        let node = self.node_journal_admission();
        let mut local = self.journal_state()?;
        if let Some(node) = node
            && local.journal_slots.unwrap_or(SLOTS) == SLOTS
        {
            drop(local);
            let shared = node.admit(self, end.saturating_duration_since(Instant::now()))?;
            self.journal_state()?.reserve_journal()?;
            let mut permit = Permit::new(self.inner.clone(), Kind::Journal);
            permit.shared = Some(shared);
            return Ok(permit);
        }
        // Standalone stores and stricter partitions need a fair turn at their own cap.
        let mut waiter = None;
        if local.journal_queue.is_some() || local.check_journal_capacity().is_err() {
            let waiting = local.journal_waiters;
            waiter = Some(self.register_journal_waiter_in(&mut local)?);
            let mut state = local;
            if state.journal_queue.is_none() {
                state.journal_queue = Some(Box::new(CommitQueue::new(
                    self.inner
                        .budget
                        .reserve(size_of::<CommitQueue>(), BudgetClass::General)?,
                )));
            }
            let ticket = state.journal_queue.as_mut().ok_or_else(lock_error)?.push(
                model::io::current(),
                waiting,
                self.limits().max_write_waiters,
                "journal append waiter limit reached",
            )?;
            let start = Instant::now();
            let result = loop {
                if let Err(e) = self.check_journal_state(&state) {
                    break Err(e);
                }
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break Err(Error::ResourceExhausted(
                        "certified journal append permit unavailable".into(),
                    ));
                }
                if state.check_journal_capacity().is_ok()
                    && state
                        .journal_queue
                        .as_ref()
                        .is_some_and(|q| q.is_next(ticket))
                {
                    break Ok(());
                }
                state = state
                    .wait_timeout(&self.inner.changed, remaining)
                    .map_err(|_| {
                        self.inner.fenced.store(true, Ordering::Release);
                        lock_error()
                    })?
                    .0;
            };
            let queue = state.journal_queue.as_mut().ok_or_else(lock_error)?;
            queue.finish(ticket, start.elapsed(), result.is_ok());
            if queue.next().is_none() {
                state.journal_queue = None;
            }
            self.inner.changed.notify_all();
            result?;
            local = state;
        }
        local.reserve_journal()?;
        drop(local);
        drop(waiter);
        let mut permit = Permit::new(self.inner.clone(), Kind::Journal);
        if let Some(node) = node {
            permit.shared = Some(node.admit(self, end.saturating_duration_since(Instant::now()))?);
        }
        Ok(permit)
    }

    /// Wait for local append capacity without taking a permit. A configured node
    /// queue still owns cross-Pool admission, including any configured wait.
    pub fn wait_for_local_journal_capacity(&self, timeout: Duration) -> Result<Option<bool>> {
        if timeout.is_zero() || self.inner.journal.node_admission.get().is_some() {
            return Ok(None);
        }
        let start = Instant::now();
        let state = self.journal_state()?;
        if state.check_journal_capacity().is_ok() {
            return Ok(Some(true));
        }
        let mut state = state;
        let waiter = self.register_journal_waiter_in(&mut state)?;
        let result = (|| {
            // Keep this guard inside the closure so the waiter can safely release
            // its registration on success, timeout or drain.
            let mut state = state;
            loop {
                self.check_journal_state(&state)?;
                if state.check_journal_capacity().is_ok() {
                    return Ok(Some(true));
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Ok(Some(false));
                }
                state = state
                    .wait_timeout(&self.inner.changed, remaining)
                    .map_err(|_| {
                        self.inner.fenced.store(true, Ordering::Release);
                        lock_error()
                    })?
                    .0;
            }
        })();
        drop(waiter);
        if let Some(trace) = model::io::trace::current() {
            trace.elapsed(model::io::trace::Stage::JournalQueue, start.elapsed());
        }
        result
    }

    fn check_journal_state(&self, state: &Admission) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if state.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        Ok(())
    }

    fn journal_state(&self) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_ADMISSION, Admission>> {
        let state = self.inner.lock_admission()?;
        self.check_journal_state(&state)?;
        Ok(state)
    }

    fn register_journal_waiter(&self) -> Result<LocalWaiter<'_>> {
        let mut state = self.journal_state()?;
        self.register_journal_waiter_in(&mut state)
    }

    fn register_journal_waiter_in(&self, state: &mut Admission) -> Result<LocalWaiter<'_>> {
        if state.journal_waiters
            >= self
                .limits()
                .max_write_waiters
                .saturating_sub(state.waiters)
        {
            return Err(Error::ResourceExhausted(
                "journal append waiter limit reached".into(),
            ));
        }
        let memory = self.inner.budget.reserve(1024, BudgetClass::General)?;
        state.journal_waiters += 1;
        Ok(LocalWaiter {
            store: self,
            _memory: memory,
        })
    }

    /// Snapshot the shared node-wide journal admission queue attached to this `Store`.
    ///
    /// The snapshot includes activity from all `Store`s attached to the same
    /// coordinator over its lifetime. Read it once per coordinator when aggregating
    /// totals. An unattached `Store` or a coordinator configured with zero timeout
    /// returns disabled, zeroed stats.
    pub fn journal_queue_stats(&self) -> CommitQueueStats {
        self.inner
            .journal
            .node_admission
            .get()
            .map_or_else(CommitQueueStats::default, |node| node.stats())
    }
}

impl Admission {
    fn check_journal_capacity(&self) -> Result<()> {
        let appends = self.journal_slots.unwrap_or(SLOTS);
        if self.journal_appends >= appends {
            return Err(Error::ResourceExhausted(
                "shard append limit reached".into(),
            ));
        }
        Ok(())
    }

    fn reserve_journal(&mut self) -> Result<()> {
        self.check_journal_capacity()?;
        self.journal_appends += 1;
        Ok(())
    }
}
