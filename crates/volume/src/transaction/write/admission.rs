use super::super::{
    Admission, LOCK_LEVEL_ADMISSION, Permit, Store, fenced, lock_error, reserve_working,
};
use super::Transaction;
use crate::{Error, Result, telemetry::Stage, tree::Tree};
use model::{
    OrderedMutexGuard,
    io::trace::{self, Stage as RequestStage},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(in crate::transaction) enum KvPageBudget {
    Local,
    Approved,
}

impl KvPageBudget {
    pub(in crate::transaction) fn transaction<T>(
        self,
        store: &Store,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<(T, u64)> {
        match self {
            Self::Local => store.transaction_wait_with_generation(timeout, operation),
            Self::Approved => {
                store.approved_cow_transaction_wait_with_generation(timeout, operation)
            }
        }
    }
}

fn trace_wait(stage: RequestStage) -> Option<trace::Span> {
    if trace::enabled() {
        trace::current().map(|trace| trace.span(stage))
    } else {
        None
    }
}
impl Store {
    pub fn begin_write(&self) -> Result<Transaction<'_>> {
        self.reclaim_pages_if_short()?;
        let trace = trace_wait(RequestStage::CommitQueue);
        let permit = self
            .inner
            .metrics
            .commit
            .measure(Stage::WriterAdmission, || self.admit_cow_writer())?;
        drop(trace);
        self.flush_delta_overlay_under_writer(true)?;
        self.write_with_permit(permit)
    }

    /// Waits for bounded writer admission on the physical CoW `Transaction` path.
    ///
    /// Pure KV mutations MUST use [`Store::commit_kv_ops`], reserving `begin_write_wait` /
    /// [`Store::transaction_wait`] for DDL and atomic read-modify-write CoW transactions.
    pub fn begin_write_wait(&self, timeout: Duration) -> Result<Transaction<'_>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        self.reclaim_pages_if_short()?;
        let permit = self.with_paused_bg_flush(|| {
            let trace = trace_wait(RequestStage::CommitQueue);
            let queued = super::super::queue::probe::now();
            let mut permit = self
                .inner
                .metrics
                .commit
                .measure(Stage::WriterAdmission, || self.wait_writer_permit(timeout))?;
            if let Some((probe, queued)) = permit._local.writer.as_mut().zip(queued) {
                probe.queued_ns = queued;
            }
            drop(trace);
            self.flush_delta_overlay_under_writer(false)?;
            Ok(permit)
        })?;
        self.write_with_permit(permit)
    }

    pub(in crate::transaction) fn begin_write_for_overlay_flush(
        &self,
        timeout: Duration,
    ) -> Result<Transaction<'_>> {
        let trace = trace_wait(RequestStage::CommitQueue);
        let permit = self
            .inner
            .metrics
            .commit
            .measure(Stage::WriterAdmission, || {
                self.wait_flush_writer_permit(timeout)
            })?;
        drop(trace);
        self.write_with_permit(permit)
    }

    pub(in crate::transaction) fn open_transaction_under_writer(&self) -> Result<Transaction<'_>> {
        self.write_with_permit(Permit::noop(self.inner.clone()))
    }

    pub(in crate::transaction) fn admit_cow_writer(&self) -> Result<Permit> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        // A nonblocking writer must not take a released slot ahead of queued writers
        // or run concurrently with active WAL overlay sessions.
        let blocked = admission.writers != 0
            || admission.overlay_writers != 0
            || admission.exclusive_cow_writer
            || admission.waiters != 0;
        let class = model::io::current();
        if blocked {
            admission.queue.deny(class);
        } else {
            admission.queue.start(class);
        }
        if blocked {
            return Err(Self::raw_writer_contention(Self::RAW_WRITER_BUSY));
        }
        admission.writers = 1;
        admission.exclusive_cow_writer = true;
        Ok(Permit::new_cow_writer(self.inner.clone()))
    }

    fn wait_admission_loop<'a>(
        &'a self,
        mut admission: OrderedMutexGuard<'a, LOCK_LEVEL_ADMISSION, Admission>,
        deadline: Instant,
        track_cow_waiter: bool,
        ready: impl Fn(&Admission) -> bool,
    ) -> Result<OrderedMutexGuard<'a, LOCK_LEVEL_ADMISSION, Admission>> {
        admission.waiters += 1;
        if track_cow_waiter {
            admission.cow_waiters += 1;
        }
        loop {
            let error = if admission.is_closed() {
                Some(Error::ResourceExhausted("raw store is draining".into()))
            } else if self.is_fenced() {
                Some(fenced())
            } else {
                None
            };
            if let Some(error) = error {
                admission.waiters -= 1;
                if track_cow_waiter {
                    admission.cow_waiters -= 1;
                }
                self.inner.changed.notify_all();
                return Err(error);
            }
            if ready(&admission) {
                admission.waiters -= 1;
                if track_cow_waiter {
                    admission.cow_waiters -= 1;
                }
                return Ok(admission);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                admission.waiters -= 1;
                if track_cow_waiter {
                    admission.cow_waiters -= 1;
                }
                self.inner.changed.notify_all();
                return Err(Store::raw_writer_contention(
                    Store::RAW_WRITER_WAIT_TIMED_OUT,
                ));
            }
            let waited = admission
                .wait_timeout(&self.inner.changed, remaining)
                .map_err(|_| {
                    self.inner.fenced.store(true, Ordering::Release);
                    lock_error()
                })?;
            admission = waited.0;
        }
    }

    pub(in crate::transaction) fn wait_writer_permit(&self, timeout: Duration) -> Result<Permit> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("writer timeout overflow".into()))?;
        let waiting = self.inner.reserve(1024, crate::budget::Class::General)?;
        let admission = self.inner.lock_admission()?;
        let permit = self.wait_queued_writer(admission, deadline)?;
        drop(waiting);
        Ok(permit)
    }

    pub(in crate::transaction) fn wait_flush_writer_permit(
        &self,
        timeout: Duration,
    ) -> Result<Permit> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("writer timeout overflow".into()))?;
        let waiting = self.inner.reserve(1024, crate::budget::Class::General)?;
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        if admission.writers == 0 {
            admission.writers = 1;
            drop(admission);
            drop(waiting);
            return Ok(Permit::new_flush_writer(self.inner.clone()));
        }
        if admission.waiters + admission.journal_waiters >= self.limits().max_write_waiters {
            return Err(Store::raw_writer_contention(Store::RAW_WRITER_WAITER_LIMIT));
        }
        admission =
            self.wait_admission_loop(admission, deadline, false, |state| state.writers == 0)?;
        admission.writers = 1;
        self.inner.changed.notify_all();
        drop(admission);
        drop(waiting);
        Ok(Permit::new_flush_writer(self.inner.clone()))
    }

    pub(in crate::transaction) fn wait_cow_writer_for_overlay_upgrade(
        &self,
        guard_active: &mut bool,
        deadline: Instant,
    ) -> Result<Option<Permit>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let waiting = self.inner.reserve(1024, crate::budget::Class::General)?;
        // Declare before `admission` so `admission` always drops before the upgrade cleanup guard.
        let mut upgrade_guard = ExclusiveUpgradeGuard {
            inner: &self.inner,
            armed: false,
        };
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        if admission.exclusive_cow_writer {
            *guard_active = false;
            admission.overlay_writers -= 1;
            if admission.overlay_writers == 0 {
                self.inner.changed.notify_all();
            }
            return Ok(None);
        }
        *guard_active = false;
        admission.overlay_writers -= 1;
        admission.exclusive_cow_writer = true;
        upgrade_guard.armed = true;
        if admission.writers != 0 || admission.overlay_writers != 0 {
            admission = self.wait_admission_loop(admission, deadline, true, |state| {
                state.writers == 0 && state.overlay_writers == 0
            })?;
        }
        admission.writers = 1;
        upgrade_guard.armed = false;
        drop(admission);
        drop(waiting);
        Ok(Some(Permit::new_cow_writer(self.inner.clone())))
    }

    fn wait_queued_writer(
        &self,
        mut admission: OrderedMutexGuard<'_, LOCK_LEVEL_ADMISSION, Admission>,
        deadline: Instant,
    ) -> Result<Permit> {
        let class = model::io::current();
        let waiting = admission.waiters;
        let limit = self
            .limits()
            .max_write_waiters
            .saturating_sub(admission.journal_waiters);
        let immediately = admission.writers == 0
            && admission.overlay_writers == 0
            && !admission.exclusive_cow_writer
            && waiting == 0;
        let fenced_before_admission = self.is_fenced();
        let draining = admission.is_closed();
        if fenced_before_admission || draining {
            admission.queue.deny(class);
            return Err(if fenced_before_admission {
                fenced()
            } else {
                Error::ResourceExhausted("raw store is draining".into())
            });
        }
        if immediately {
            admission.queue.start(class);
            admission.writers = 1;
            admission.exclusive_cow_writer = true;
        } else {
            let ticket =
                admission
                    .queue
                    .push(class, waiting, limit, Store::RAW_WRITER_WAITER_LIMIT)?;
            let began = Instant::now();
            admission.waiters += 1;
            admission.cow_waiters += 1;
            let result = loop {
                if admission.is_closed() {
                    break Err(Error::ResourceExhausted("raw store is draining".into()));
                }
                if self.is_fenced() {
                    break Err(fenced());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break Err(Store::raw_writer_contention(
                        Store::RAW_WRITER_WAIT_TIMED_OUT,
                    ));
                }
                if admission.writers == 0
                    && admission.overlay_writers == 0
                    && !admission.exclusive_cow_writer
                    && admission.queue.is_next(ticket)
                {
                    break Ok(());
                }
                admission = admission
                    .wait_timeout(&self.inner.changed, remaining)
                    .map_err(|_| {
                        self.inner.fenced.store(true, Ordering::Release);
                        lock_error()
                    })?
                    .0;
            };
            admission.waiters -= 1;
            admission.cow_waiters -= 1;
            admission
                .queue
                .finish(ticket, began.elapsed(), result.is_ok());
            if let Err(error) = result {
                self.inner.changed.notify_all();
                return Err(error);
            }
            admission.writers = 1;
            admission.exclusive_cow_writer = true;
        }
        Ok(Permit::new_cow_writer(self.inner.clone()))
    }

    pub(in crate::transaction) fn write_with_permit(
        &self,
        permit: Permit,
    ) -> Result<Transaction<'_>> {
        let working = reserve_working(&self.inner)?;
        let group = self
            .inner
            .metrics
            .commit
            .measure(Stage::GroupMutexWait, || {
                let _wait = trace_wait(RequestStage::GroupMutexWait);
                self.inner.lock_group()
            })?;
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        let mut group = group;
        self.inner.reclaim_pages(&mut group)?;
        let tree = Tree::new(group.root());
        Ok(Transaction {
            group,
            inner: &self.inner,
            tree,
            overlay: super::overlay::Overlay::new(&self.inner)?,
            operations: 0,
            logical_bytes: 0,
            reserved: crate::budget::WriteCost::default(),
            appended_bytes: 0,
            retired: Vec::new(),
            epoch: None,
            mandatory: false,
            projection_image: None,
            reserve: None,
            dirty: false,
            failed: false,
            closed: false,
            _working: working,
            _permit: permit,
            commit_guards: super::CommitGuards::new(),
        })
    }

    pub fn transaction<T>(
        &self,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        Self::finish_transaction(self.begin_write()?, operation, Transaction::commit)
    }

    /// Waits for bounded writer admission, then runs the callback exactly once.
    /// Commit errors, including uncertain publication, are never retried.
    ///
    /// Pure KV mutations MUST use [`Store::commit_kv_ops`], reserving `transaction_wait` for
    /// DDL and atomic read-modify-write CoW transactions.
    pub fn transaction_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        self.transaction_wait_with_generation(timeout, operation)
            .map(|(value, _)| value)
    }

    /// Return the generation published by this transaction before releasing the writer.
    pub fn transaction_wait_with_generation<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<(T, u64)> {
        Self::finish_transaction_with_generation(
            self.begin_write_wait(timeout)?,
            operation,
            Transaction::commit,
        )
    }

    /// Run a CoW transaction for an already approved replicated mutation.
    /// The caller claimed its pages when it accepted it, so a shortage does not refuse.
    /// Its page budget is a replica-agreed constant. Return a typed budget
    /// error after rollback so the approval owner can report an invariant trip.
    pub fn approved_cow_transaction_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        self.approved_cow_transaction_wait_with_generation(timeout, operation)
            .map(|(value, _)| value)
    }

    /// Return the generation published by this transaction before releasing the writer.
    pub fn approved_cow_transaction_wait_with_generation<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<(T, u64)> {
        let mut transaction = self.begin_write_wait(timeout)?;
        transaction.mandatory();
        Self::finish_transaction_with_generation(
            transaction,
            operation,
            Transaction::commit_with_replicated_page_budget,
        )
    }

    /// Run a local CoW transaction and report a definite page-budget rejection
    /// after rollback.
    pub fn local_cow_transaction_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        self.local_cow_transaction_wait_with_generation(timeout, operation)
            .map(|(value, _)| value)
    }

    /// Return the generation published by this transaction before releasing the writer.
    pub fn local_cow_transaction_wait_with_generation<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<(T, u64)> {
        Self::finish_transaction_with_generation(
            self.begin_write_wait(timeout)?,
            operation,
            Transaction::commit_with_page_budget_error,
        )
    }

    /// Commit an authorized writer revocation using the same writer and durable root
    /// publication. Only bounded, same-sized replacements of existing rows may use
    /// the reserve. No payload pages or checkpoint can be staged by this operation.
    pub fn transaction_writer_revocation_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        Self::finish_transaction(
            self.begin_write_wait(timeout)?,
            operation,
            Transaction::commit_writer_revocation,
        )
    }

    pub(in crate::transaction) fn finish_transaction<'a, T>(
        transaction: Transaction<'a>,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
        commit: impl FnOnce(Transaction<'a>) -> Result<u64>,
    ) -> Result<T> {
        Self::finish_transaction_with_generation(transaction, operation, commit)
            .map(|(value, _)| value)
    }

    pub(in crate::transaction) fn finish_transaction_with_generation<'a, T>(
        mut transaction: Transaction<'a>,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
        commit: impl FnOnce(Transaction<'a>) -> Result<u64>,
    ) -> Result<(T, u64)> {
        match catch_unwind(AssertUnwindSafe(|| operation(&mut transaction))) {
            Ok(Ok(result)) => {
                let generation = commit(transaction)?;
                Ok((result, generation))
            }
            Ok(Err(error)) => {
                transaction.abort()?;
                Err(error)
            }
            Err(payload) => {
                drop(transaction);
                resume_unwind(payload)
            }
        }
    }
}

struct ExclusiveUpgradeGuard<'a> {
    inner: &'a super::super::Inner,
    armed: bool,
}

impl Drop for ExclusiveUpgradeGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut admission) = self.inner.lock_admission() {
            admission.exclusive_cow_writer = false;
            self.inner.changed.notify_all();
        } else {
            self.inner.changed.notify_all();
        }
    }
}
