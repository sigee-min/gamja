use super::Runtime;
use model::{
    Error, ExponentialBackoff, Result,
    io::{self, Class},
    lock_order,
};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use volume::journal::approval::ApprovalJournal;

const MAX_BUSY_WAIT: Duration = Duration::from_secs(2);
const CONTENTION_BACKOFF: ExponentialBackoff =
    ExponentialBackoff::new(Duration::from_micros(100), Duration::from_millis(5));

#[derive(Default)]
pub(super) struct CheckpointSync {
    pub(super) in_flight: usize,
    pub(super) epoch: u64,
}

pub(super) struct CheckpointInFlight<'a> {
    runtime: &'a Runtime,
    entered: bool,
    contended_busy: bool,
}

impl<'a> CheckpointInFlight<'a> {
    pub(super) fn enter(runtime: &'a Runtime) -> Self {
        let Ok(mut state) = runtime.checkpoint_sync.lock() else {
            runtime.fenced.store(true, Ordering::Release);
            runtime.checkpoint_done.notify_all();
            return Self {
                runtime,
                entered: false,
                contended_busy: false,
            };
        };
        state.in_flight += 1;
        Self {
            runtime,
            entered: true,
            contended_busy: false,
        }
    }

    pub(super) fn mark_contended_busy(&mut self) {
        self.contended_busy = true;
    }
}

impl Drop for CheckpointInFlight<'_> {
    fn drop(&mut self) {
        if !self.entered {
            return;
        }
        let Ok(mut state) = self.runtime.checkpoint_sync.lock() else {
            self.runtime.fenced.store(true, Ordering::Release);
            self.runtime.checkpoint_done.notify_all();
            return;
        };
        state.in_flight = state.in_flight.saturating_sub(1);
        if !self.contended_busy {
            state.epoch = state.epoch.wrapping_add(1);
            self.runtime.checkpoint_done.notify_all();
        }
    }
}

impl Runtime {
    pub fn checkpoint_batch_limit(&self) -> usize {
        crate::owner::checkpoint_batch_limit(&self.bound.pool.store)
    }

    pub fn notify_checkpoint(&self) {
        self.notify_checkpoint_progress();
        let Ok(mut wake) = self.checkpoint_signal.lock() else {
            self.fenced.store(true, Ordering::Release);
            self.checkpoint_wakeup.notify_all();
            return;
        };
        *wake = true;
        self.checkpoint_wakeup.notify_all();
    }

    pub(super) fn notify_checkpoint_progress(&self) {
        let Ok(mut state) = self.checkpoint_sync.lock() else {
            self.fenced.store(true, Ordering::Release);
            self.checkpoint_done.notify_all();
            return;
        };
        state.epoch = state.epoch.wrapping_add(1);
        self.checkpoint_done.notify_all();
    }

    /// Pending records fill half the slots of a lane, or half its payload is still protected.
    fn checkpoint_pressure(&self) -> bool {
        self.bound
            .shared
            .executor
            .pending_status()
            .is_ok_and(|status| {
                status.max_occupied() >= status.max_lane / 2
                    || !status.is_empty() && status.payload.iter().any(|lane| lane.is_half_full())
            })
    }

    pub(crate) fn notify_checkpoint_if_needed(&self) {
        if self.checkpoint_pressure() {
            self.notify_checkpoint();
        }
    }

    pub fn wait_checkpoint(&self, timeout: Duration) -> bool {
        // Payload a reader held back becomes reusable here, with no further append.
        let _ = self.bound.shared.executor.release_payload();
        let Ok(mut wake) = self.checkpoint_signal.lock() else {
            self.fenced.store(true, Ordering::Release);
            return false;
        };
        if std::mem::take(&mut *wake) {
            return true;
        }
        if self.checkpoint_pressure()
            || self
                .bound
                .shared
                .executor
                .is_closed_and_idle()
                .unwrap_or(true)
        {
            return true;
        }
        let Ok((mut wake, _)) = lock_order::wait_timeout(&self.checkpoint_wakeup, wake, timeout)
        else {
            self.fenced.store(true, Ordering::Release);
            return false;
        };
        std::mem::take(&mut *wake)
    }

    /// Run after fencing dataset writers and again on promotion. Only the normal
    /// checkpoint may retire approval slots. A false result keeps the catalog
    /// phase unchanged until a later bounded step can prove the dataset idle.
    pub fn checkpoint_for_retirement(&self, dataset: model::DatasetId) -> Result<bool> {
        self.require_writable()?;
        let projection = &self.bound.shared.projection;
        let pending = || projection.has_dataset(dataset);
        if pending()? {
            match self.try_checkpoint(self.checkpoint_batch_limit()) {
                Err(error) if ApprovalJournal::is_checkpoint_contention(&error) => {
                    return Ok(false);
                }
                result => {
                    result?;
                }
            }
        }
        self.require_writable()?;
        Ok(!pending()?)
    }

    /// Retry-safe checkpoint settle for COW barriers running under live traffic.
    pub fn settle_pending(&self, has_pending: impl FnMut() -> Result<bool>) -> Result<()> {
        self.settle_pending_inner(has_pending, None)
    }

    /// Settle all pending approval-journal mutations into `MetadataStore` before capturing a
    /// shard branch or stack snapshot cut.
    pub fn settle_all_pending_objects(&self) -> Result<()> {
        self.settle_pending(|| Ok(!self.bound.shared.executor.pending_status()?.is_empty()))
    }

    pub(crate) fn settle_stack_cut(&self) -> Result<()> {
        // Empty checkpoint lanes can still have an earlier submission in dispatch.
        // Drop the permit before waiting so that submission can finish.
        let executor = &self.bound.shared.executor;
        let _permit = self.wait_on_contention(|| {
            if let Some(permit) = self.decisions.try_write()
                && executor.is_idle()?
            {
                return Ok(permit);
            }
            Err(Error::ResourceExhausted(
                ApprovalJournal::CHECKPOINT_BUSY.into(),
            ))
        })?;
        self.settle_all_pending_objects()?;
        self.wait_on_contention(|| executor.settle_payload_release())
    }

    fn wait_on_contention<T>(&self, mut attempt: impl FnMut() -> Result<T>) -> Result<T> {
        let deadline = Instant::now() + MAX_BUSY_WAIT;
        let mut backoff = CONTENTION_BACKOFF;
        loop {
            let epoch = self.checkpoint_epoch()?;
            match attempt() {
                Err(error)
                    if ApprovalJournal::is_checkpoint_contention(&error)
                        && Instant::now() < deadline =>
                {
                    self.wait_checkpoint_progress(epoch, backoff.next_delay(), deadline)?;
                }
                result => return result,
            }
        }
    }

    pub(crate) fn settle_pending_bounded(
        &self,
        has_pending: impl FnMut() -> Result<bool>,
        max_records: usize,
    ) -> Result<()> {
        self.settle_pending_inner(has_pending, Some(max_records))
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<usize> {
        self.wait_on_contention(|| self.try_checkpoint(maximum))
    }

    pub(crate) fn try_checkpoint(&self, maximum: usize) -> Result<usize> {
        let mut in_flight = CheckpointInFlight::enter(self);
        let result = io::with_class(Class::Background, || {
            Ok(self.bound.checkpoint(maximum)?.count())
        });
        if result
            .as_ref()
            .is_err_and(ApprovalJournal::is_checkpoint_busy)
        {
            in_flight.mark_contended_busy();
        }
        result
    }

    pub(super) fn checkpoint_epoch(&self) -> Result<u64> {
        let state = self
            .checkpoint_sync
            .lock()
            .map_err(|_| self.fence_poisoned("approval checkpoint sync mutex poisoned"))?;
        Ok(state.epoch)
    }

    /// A full payload ring empties through a checkpoint, so the dispatcher makes room
    /// instead of refusing the writes. Checkpoint and capacity errors are returned at once.
    /// The wait is bounded; when it ends without room (a reader stays), publication refuses.
    pub(super) fn wait_payload_room(
        &self,
        mut has_room: impl FnMut() -> Result<bool>,
    ) -> Result<()> {
        const STALL: Duration = Duration::from_secs(2);
        const LIMIT: Duration = Duration::from_secs(30);
        let started = Instant::now();
        let mut progressed = started;
        let mut projected = self.projected_order();
        let mut backoff = CONTENTION_BACKOFF;
        while !has_room()? && progressed.elapsed() < STALL && started.elapsed() < LIMIT {
            let deadline = (started + LIMIT).min(progressed + STALL);
            let step = backoff.next_delay();
            self.bound
                .pool
                .store
                .wait_approval_walk(deadline.min(Instant::now() + step))?;
            // Contention means another caller is working; waiting on it may outlast a stall.
            let advancing = match self.try_checkpoint(self.checkpoint_batch_limit()) {
                Ok(count) => count > 0,
                Err(error) if ApprovalJournal::is_checkpoint_contention(&error) => true,
                Err(error) => return Err(error),
            };
            // A checkpoint stands even when its payload cannot be released; report why.
            self.bound.shared.executor.release_payload()?;
            // Our own checkpoint also signals its epoch. Wait for the next
            // notification (including projection) within the same stall budget.
            let now = self.projected_order();
            if advancing || now != projected {
                projected = now;
                progressed = Instant::now();
            }
            self.wait_checkpoint_progress(self.checkpoint_epoch()?, step, deadline)?;
        }
        Ok(())
    }

    pub(super) fn wait_checkpoint_progress(
        &self,
        observed_epoch: u64,
        step: Duration,
        deadline: Instant,
    ) -> Result<()> {
        let step_deadline = deadline.min(Instant::now() + step);
        let mut state = self
            .checkpoint_sync
            .lock()
            .map_err(|_| self.fence_poisoned("approval checkpoint sync mutex poisoned"))?;
        loop {
            if state.epoch != observed_epoch {
                return Ok(());
            }
            let target = if state.in_flight > 0 {
                deadline
            } else {
                step_deadline
            };
            let Some(wait_for) = target.checked_duration_since(Instant::now()) else {
                return Ok(());
            };
            if wait_for.is_zero() {
                return Ok(());
            }
            let (next_state, _) = self
                .checkpoint_done
                .wait_timeout(state, wait_for)
                .map_err(|_| self.fence_poisoned("approval checkpoint sync mutex poisoned"))?;
            state = next_state;
        }
    }

    fn settle_pending_inner(
        &self,
        mut has_pending: impl FnMut() -> Result<bool>,
        max_records: Option<usize>,
    ) -> Result<()> {
        const MAX_EMPTY_WAIT: Duration = Duration::from_millis(50);
        let batch = self.checkpoint_batch_limit();
        let mut busy_deadline: Option<Instant> = None;
        let mut empty_deadline: Option<Instant> = None;
        let mut backoff = CONTENTION_BACKOFF;
        let mut settled = 0usize;
        while has_pending()? {
            if max_records.is_some_and(|limit| settled >= limit) {
                break;
            }
            self.require_healthy()?;
            if self.bound.pool.store.is_draining() {
                return Err(Error::ResourceExhausted("raw store is draining".into()));
            }
            let observed_epoch = self.checkpoint_epoch()?;
            match self.try_checkpoint(batch) {
                Ok(0) => {
                    let deadline =
                        *empty_deadline.get_or_insert_with(|| Instant::now() + MAX_EMPTY_WAIT);
                    if Instant::now() >= deadline {
                        return Err(Error::Corruption(
                            "pending approval has no checkpointable journal record".into(),
                        ));
                    }
                    self.wait_checkpoint_progress(observed_epoch, backoff.next_delay(), deadline)?;
                }
                Ok(count) => {
                    settled = settled.saturating_add(count);
                    busy_deadline = None;
                    empty_deadline = None;
                    backoff.reset();
                }
                Err(error) if ApprovalJournal::is_checkpoint_contention(&error) => {
                    let deadline =
                        *busy_deadline.get_or_insert_with(|| Instant::now() + MAX_BUSY_WAIT);
                    if Instant::now() >= deadline {
                        return Err(error);
                    }
                    self.wait_checkpoint_progress(observed_epoch, backoff.next_delay(), deadline)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}
