use super::capture;
use model::{Error, ExponentialBackoff, Result, io};
use parking_lot::{Condvar, Mutex};
use pool::{
    StoreTelemetryView,
    approval::{Owner, Runtime},
};
use std::{
    sync::{Arc, OnceLock},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use volume::budget::MemoryLease;
use volume::fault::{RetryClass, retry_class};
use volume::journal::approval::ApprovalJournal;

const DISPATCH_WAIT: Duration = Duration::from_millis(50);
const CHECKPOINT_WAIT: Duration = Duration::from_millis(250);
const PUBLICATION_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const CHECKPOINT_STOPPING_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(1, 2);
const CHECKPOINT_CONTENTION_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(2, 20);
const CHECKPOINT_RESOURCE_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(5, 50);
const WORKER_STATE_BYTES: usize = 4096;
const MAX_STOPPING_CONTENTION_RETRIES: usize = 200;

struct CheckpointSignalState {
    ready: bool,
    stopped: bool,
    failed: bool,
}

impl Default for CheckpointSignalState {
    fn default() -> Self {
        Self {
            ready: true,
            stopped: false,
            failed: false,
        }
    }
}

#[derive(Default)]
struct CheckpointSignal {
    state: Mutex<CheckpointSignalState>,
    wakeup: Condvar,
}

impl CheckpointSignal {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_ready(true)
    }

    fn with_ready(ready: bool) -> Self {
        Self {
            state: Mutex::new(CheckpointSignalState {
                ready,
                stopped: false,
                failed: false,
            }),
            wakeup: Condvar::new(),
        }
    }

    fn signal_ready(&self) {
        let mut state = self.state.lock();
        state.ready = true;
        self.wakeup.notify_all();
    }

    fn wait_until_ready(&self) -> bool {
        let mut state = self.state.lock();
        while !state.ready && !state.stopped && !state.failed {
            self.wakeup.wait(&mut state);
        }
        state.ready && !state.failed
    }

    fn is_stopped(&self) -> bool {
        self.state.lock().stopped
    }

    fn signal_stop(&self) {
        let mut state = self.state.lock();
        state.stopped = true;
        self.wakeup.notify_all();
    }

    fn signal_failed(&self) {
        let mut state = self.state.lock();
        state.failed = true;
        self.wakeup.notify_all();
    }

    fn wait_backoff(&self, duration: Duration, already_stopping: bool) {
        let deadline = Instant::now() + duration;
        let mut state = self.state.lock();
        loop {
            if state.failed || (!already_stopping && state.stopped) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            let wait = self.wakeup.wait_for(&mut state, remaining);
            if wait.timed_out() {
                return;
            }
        }
    }
}

#[derive(Default)]
struct WorkerFailure(OnceLock<Error>);

impl WorkerFailure {
    fn record(&self, runtime: &Runtime, operation: &'static str, error: Error) {
        use model::log::Field;

        // Publish the failed state only after the first diagnostic. A peer
        // observing a generic fence can still recover its original cause.
        self.0.get_or_init(|| {
            let (operation, cause) = match runtime.journal_failure() {
                Some(cause) => (cause.operation, &cause.error),
                None => (operation, &error),
            };
            let worker = thread::current();
            let (io_kind, errno) = match cause {
                Error::Io(e) => (Some(e.kind()), e.raw_os_error()),
                _ => (None, None),
            };
            // Never format the error itself, even borrowed messages may contain private data.
            model::log::error(
                "gamja-agent",
                "shared approval worker failed",
                &[
                    Field::u64("shard_id", runtime.shard_id().into()),
                    Field::str("worker", worker.name().unwrap_or("approval")),
                    Field::str("operation", operation),
                    Field::str("kind", cause.kind().code()),
                    Field::debug("io_kind", &io_kind),
                    Field::debug("errno", &errno),
                ],
            );
            cause.duplicate()
        });
    }
}

pub struct ApprovalWorkers {
    workers: Mutex<Vec<RuntimeWorkers>>,
    failed: Arc<WorkerFailure>,
}

struct RuntimeWorkers {
    runtime: Arc<Runtime>,
    checkpoint_signal: Arc<CheckpointSignal>,
    dispatch: Vec<JoinHandle<()>>,
    checkpoint: Option<JoinHandle<()>>,
    _memory: MemoryLease,
}

struct PanicGuard<'a> {
    failed: &'a WorkerFailure,
    runtime: &'a Runtime,
    checkpoint_signal: &'a CheckpointSignal,
    armed: bool,
}

impl<'a> PanicGuard<'a> {
    fn new(
        failed: &'a WorkerFailure,
        runtime: &'a Runtime,
        checkpoint_signal: &'a CheckpointSignal,
    ) -> Self {
        Self {
            failed,
            runtime,
            checkpoint_signal,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.failed.record(
                self.runtime,
                "panic",
                Error::outcome_unknown("approval worker panicked"),
            );
            self.checkpoint_signal.signal_failed();
            self.runtime.notify_checkpoint();
        }
    }
}

impl ApprovalWorkers {
    pub fn start(owners: &[(&Owner, usize)]) -> Result<Self> {
        Self::start_with_checkpoint_ready(owners, true)
    }

    /// Start dispatch workers immediately while deferring background checkpoint execution until
    /// [`Self::enable_checkpoints`] is called (used so startup hooks like the S3 event subscriber
    /// registry attach before uncheckpointed approval-journal replay runs).
    pub fn start_deferred_checkpoints(owners: &[(&Owner, usize)]) -> Result<Self> {
        Self::start_with_checkpoint_ready(owners, false)
    }

    fn start_with_checkpoint_ready(owners: &[(&Owner, usize)], ready: bool) -> Result<Self> {
        let failed = Arc::new(WorkerFailure::default());
        let set = Self {
            workers: Mutex::new(Vec::new()),
            failed,
        };
        for &(owner, requested_dispatch) in owners {
            set.attach_owner_inner(owner, requested_dispatch, ready)?;
        }
        Ok(set)
    }

    /// Release deferred checkpoint workers so pending approval-journal entries begin checkpointing.
    pub fn enable_checkpoints(&self) {
        let guard = self.workers.lock();
        for worker in guard.iter() {
            worker.checkpoint_signal.signal_ready();
            worker.runtime.notify_checkpoint();
        }
    }

    pub fn attach_owner(&self, owner: &Owner, requested_dispatch: usize) -> Result<()> {
        self.attach_owner_inner(owner, requested_dispatch, true)
    }

    fn attach_owner_inner(
        &self,
        owner: &Owner,
        requested_dispatch: usize,
        checkpoint_ready: bool,
    ) -> Result<()> {
        let index = self.workers.lock().len();
        let runtime = owner.runtime();
        runtime.require_healthy()?;
        let dispatch_count = requested_dispatch.clamp(1, 2);
        let memory = runtime.reserve_memory(WORKER_STATE_BYTES * (dispatch_count + 1))?;
        let checkpoint_signal = Arc::new(CheckpointSignal::with_ready(checkpoint_ready));
        let mut entry = RuntimeWorkers {
            runtime: runtime.clone(),
            checkpoint_signal: checkpoint_signal.clone(),
            dispatch: Vec::with_capacity(dispatch_count),
            checkpoint: None,
            _memory: memory,
        };
        for slot in 0..dispatch_count {
            let worker_runtime = runtime.clone();
            let worker_signal = checkpoint_signal.clone();
            let worker_failed = self.failed.clone();
            let handle = match thread::Builder::new()
                .name(format!("gamja-apv-d-{index}-{slot}"))
                .spawn(move || dispatch_loop(worker_runtime, worker_signal, worker_failed))
            {
                Ok(handle) => handle,
                Err(error) => {
                    self.workers.lock().push(entry);
                    return Err(error.into());
                }
            };
            entry.dispatch.push(handle);
        }
        let worker_runtime = runtime.clone();
        let worker_failed = self.failed.clone();
        let handle = match thread::Builder::new()
            .name(format!("gamja-apv-c-{index}"))
            .spawn(move || checkpoint_loop(worker_runtime, checkpoint_signal, worker_failed))
        {
            Ok(handle) => handle,
            Err(error) => {
                self.workers.lock().push(entry);
                return Err(error.into());
            }
        };
        entry.checkpoint = Some(handle);
        self.workers.lock().push(entry);
        Ok(())
    }

    pub fn has_failed(&self) -> bool {
        self.failed.0.get().is_some()
    }

    pub(crate) fn journal_fenced(&self) -> bool {
        self.workers
            .lock()
            .iter()
            .any(|worker| worker.runtime.require_healthy().is_err())
    }

    pub fn shutdown(&mut self) -> Result<()> {
        self.stop_and_join()?;
        if self.has_failed() {
            return Err(Error::outcome_unknown(
                "shared approval worker stopped; reopen the Store",
            ));
        }
        Ok(())
    }

    /// During recovery the supervisor already knows about the fence. Still
    /// propagate failures closing admission or joining any worker.
    pub(crate) fn stop_and_join(&mut self) -> Result<()> {
        let workers = std::mem::take(&mut *self.workers.lock());
        let mut failure = None;
        for worker in &workers {
            capture(&mut failure, worker.runtime.close_admission());
        }
        for mut worker in workers {
            for handle in worker.dispatch.drain(..) {
                if handle.join().is_err() {
                    self.failed.record(
                        &worker.runtime,
                        "dispatch_join",
                        Error::outcome_unknown("dispatch worker panicked"),
                    );
                    capture(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "shared approval dispatch worker panicked".into(),
                        )),
                    );
                }
            }
            worker.checkpoint_signal.signal_stop();
            worker.runtime.notify_checkpoint();
            if let Some(handle) = worker.checkpoint.take()
                && handle.join().is_err()
            {
                self.failed.record(
                    &worker.runtime,
                    "checkpoint_join",
                    Error::outcome_unknown("checkpoint worker panicked"),
                );
                capture(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "shared approval checkpoint worker panicked".into(),
                    )),
                );
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for ApprovalWorkers {
    fn drop(&mut self) {
        if !self.workers.get_mut().is_empty() {
            let _ = self.shutdown();
        }
    }
}

fn dispatch_loop(
    runtime: Arc<Runtime>,
    checkpoint_signal: Arc<CheckpointSignal>,
    failed: Arc<WorkerFailure>,
) {
    let mut guard = PanicGuard::new(&failed, &runtime, &checkpoint_signal);
    loop {
        match runtime.dispatch_batch(DISPATCH_WAIT) {
            Ok(count) if count > 0 => continue,
            Ok(_) => match runtime.is_closed_and_idle() {
                Ok(true) => break,
                Ok(false) => {
                    if runtime
                        .pending_status()
                        .is_ok_and(|status| status.max_occupied() >= status.max_lane / 2)
                    {
                        runtime.notify_checkpoint();
                    }
                }
                Err(error) => {
                    failed.record(&runtime, "dispatch_idle", error);
                    checkpoint_signal.signal_failed();
                    runtime.notify_checkpoint();
                    break;
                }
            },
            Err(error) => {
                failed.record(&runtime, "dispatch", error);
                checkpoint_signal.signal_failed();
                runtime.notify_checkpoint();
                break;
            }
        }
    }
    guard.disarm();
}

/// Whether a failed checkpoint is retried after the resource backoff.
///
/// Only transient storage backpressure is retried. This site's policy, on top
/// of the Store's retry authority: an indeterminate or device failure means the
/// journal may have fenced itself, so the worker fails closed instead of
/// retrying, and permanent exhaustions (an approval that never fits one
/// checkpoint, or a permanent filesystem resource/counter exhaustion) would
/// otherwise spin forever.
fn is_checkpoint_backpressure(error: &Error) -> bool {
    retry_class(error) == RetryClass::Backpressure
        && !matches!(
            error,
            Error::ResourceExhausted(m)
                if m.as_ref() == filesystem::model::Error::RESOURCE_MESSAGE
        )
}

trait CheckpointDriver {
    fn checkpoint_batch_limit(&self) -> usize;
    fn pending_total(&self) -> Result<usize>;
    fn checkpoint(&self, batch: usize) -> Result<usize>;
    fn require_healthy(&self) -> Result<()>;
    fn retry_deferred_publications(&self, now: Instant);
    fn wait_checkpoint(&self, timeout: Duration);
}

impl CheckpointDriver for Runtime {
    fn checkpoint_batch_limit(&self) -> usize {
        Runtime::checkpoint_batch_limit(self)
    }

    fn pending_total(&self) -> Result<usize> {
        Ok(self.pending_status()?.total)
    }

    fn checkpoint(&self, batch: usize) -> Result<usize> {
        Runtime::background_checkpoint(self, batch)
    }

    fn require_healthy(&self) -> Result<()> {
        Runtime::require_healthy(self)
    }

    fn retry_deferred_publications(&self, now: Instant) {
        retry_deferred_publications(self, now);
    }

    fn wait_checkpoint(&self, timeout: Duration) {
        Runtime::wait_checkpoint(self, timeout);
    }
}

fn checkpoint_loop(
    runtime: Arc<Runtime>,
    checkpoint_signal: Arc<CheckpointSignal>,
    failed: Arc<WorkerFailure>,
) {
    let mut guard = PanicGuard::new(&failed, &runtime, &checkpoint_signal);
    if let Err(error) =
        run_checkpoint_loop(&*runtime, &checkpoint_signal, PUBLICATION_RETRY_INTERVAL)
    {
        failed.record(&runtime, "checkpoint", error);
    }
    guard.disarm();
}

fn run_checkpoint_loop(
    driver: &impl CheckpointDriver,
    checkpoint_signal: &CheckpointSignal,
    publication_retry_interval: Duration,
) -> Result<()> {
    // If startup aborted, leave the journal intact for replay with a hydrated registry.
    if !checkpoint_signal.wait_until_ready() {
        return Ok(());
    }
    let batch = driver.checkpoint_batch_limit();
    let mut stopping_retries = 0usize;
    let mut stopping_backoff = CHECKPOINT_STOPPING_BACKOFF;
    let mut contention_backoff = CHECKPOINT_CONTENTION_BACKOFF;
    let mut resource_backoff = CHECKPOINT_RESOURCE_BACKOFF;
    let mut next_publication_retry = Instant::now();
    loop {
        let stopping = checkpoint_signal.is_stopped();
        let pending = driver.pending_total()?;
        if pending > 0 {
            if !stopping {
                let now = Instant::now();
                if now >= next_publication_retry {
                    driver.require_healthy()?;
                    driver.retry_deferred_publications(now);
                    next_publication_retry = Instant::now() + publication_retry_interval;
                }
            }
            match io::with_class(io::Class::Background, || driver.checkpoint(batch)) {
                Ok(0) => {
                    if stopping {
                        break;
                    }
                }
                Ok(_) => {
                    stopping_retries = 0;
                    stopping_backoff.reset();
                    contention_backoff.reset();
                    resource_backoff.reset();
                    continue;
                }
                Err(error)
                    if ApprovalJournal::is_checkpoint_contention(&error)
                        && driver.require_healthy().is_ok() =>
                {
                    if stopping {
                        stopping_retries += 1;
                        if stopping_retries > MAX_STOPPING_CONTENTION_RETRIES {
                            break;
                        }
                        checkpoint_signal.wait_backoff(stopping_backoff.next_delay(), true);
                    } else {
                        checkpoint_signal.wait_backoff(contention_backoff.next_delay(), false);
                    }
                    continue;
                }
                Err(error)
                    if is_checkpoint_backpressure(&error)
                        && !stopping
                        && driver.require_healthy().is_ok() =>
                {
                    checkpoint_signal.wait_backoff(resource_backoff.next_delay(), false);
                    continue;
                }
                Err(error) => {
                    if !stopping || driver.require_healthy().is_err() {
                        return Err(error);
                    }
                    break;
                }
            }
        }
        stopping_backoff.reset();
        contention_backoff.reset();
        resource_backoff.reset();
        if stopping {
            break;
        }
        driver.require_healthy()?;
        driver.retry_deferred_publications(Instant::now());
        next_publication_retry = Instant::now() + publication_retry_interval;
        driver.wait_checkpoint(CHECKPOINT_WAIT);
    }
    Ok(())
}

/// Drive the owner's bounded live outbox retry so deferred publication notifications and
/// acknowledgements clear without an owner restart; failures back off inside the Pool.
fn retry_deferred_publications(runtime: &Runtime, now: Instant) {
    let pool = runtime.pool();
    let Some(attempt) = io::with_class(io::Class::Background, || {
        pool.retry_deferred_publications(now)
    }) else {
        return;
    };
    let progress = pool.publication_retry_progress();
    let applied = model::log::Field::usize("applied", attempt.applied);
    let total = model::log::Field::u64("total_applied", progress.applied);
    let failures = model::log::Field::u64("failures", progress.failures);
    let pending = model::log::Field::bool("pending", attempt.pending);
    match &attempt.error {
        Some(error) => model::log::warn(
            "gamja-agent",
            "deferred publication retry failed",
            &[
                applied,
                total,
                failures,
                pending,
                model::log::Field::display("error", error),
            ],
        ),
        None if attempt.applied > 0 => model::log::info(
            "gamja-agent",
            "deferred publications reconciled",
            &[applied, total, failures, pending],
        ),
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ReplicationRole;
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn checkpoint_retries_only_backpressure() {
        assert!(is_checkpoint_backpressure(&Error::ResourceExhausted(
            "memory budget".into()
        )));
        assert!(is_checkpoint_backpressure(
            &Error::segment_reserve_exhausted()
        ));
        for error in [
            Error::ResourceExhausted(ApprovalJournal::CHECKPOINT_UNFIT.into()),
            Error::from(filesystem::model::Error::Resource),
            Error::OutcomeUnknown("journal fenced".into()),
            Error::Io(std::io::Error::other("disk")),
            Error::Conflict("conflict".into()),
            Error::Corruption("corrupt".into()),
        ] {
            assert!(!is_checkpoint_backpressure(&error), "{error}");
        }
    }

    #[test]
    fn checkpoint_signal_wait_backoff_wakes_immediately_on_stop() {
        let signal = Arc::new(CheckpointSignal::new());
        let entered = Arc::new(Barrier::new(2));
        let start = Instant::now();
        let waiter = {
            let signal = signal.clone();
            let entered = entered.clone();
            thread::spawn(move || {
                entered.wait();
                signal.wait_backoff(Duration::from_secs(2), false);
            })
        };
        entered.wait();
        signal.signal_stop();
        waiter.join().unwrap();
        assert!(start.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn checkpoint_signal_wait_backoff_wakes_immediately_on_failure() {
        let signal = Arc::new(CheckpointSignal::new());
        let entered = Arc::new(Barrier::new(2));
        let start = Instant::now();
        let waiter = {
            let signal = signal.clone();
            let entered = entered.clone();
            thread::spawn(move || {
                entered.wait();
                signal.wait_backoff(Duration::from_secs(2), true);
            })
        };
        entered.wait();
        signal.signal_failed();
        waiter.join().unwrap();
        assert!(start.elapsed() < Duration::from_millis(250));
    }

    #[derive(Clone, Copy)]
    enum CheckpointBehavior {
        Progress,
        Contention,
        Backpressure,
    }

    struct BusyCheckpointDriver {
        signal: Arc<CheckpointSignal>,
        behavior: CheckpointBehavior,
        healthy: AtomicBool,
        checkpoints: std::sync::atomic::AtomicUsize,
        retry_attempts: std::sync::atomic::AtomicUsize,
        transient_faults_left: std::sync::atomic::AtomicUsize,
        recovered: AtomicBool,
    }

    impl BusyCheckpointDriver {
        fn new(
            signal: Arc<CheckpointSignal>,
            behavior: CheckpointBehavior,
            transient_faults: usize,
        ) -> Self {
            Self {
                signal,
                behavior,
                healthy: AtomicBool::new(true),
                checkpoints: std::sync::atomic::AtomicUsize::new(0),
                retry_attempts: std::sync::atomic::AtomicUsize::new(0),
                transient_faults_left: std::sync::atomic::AtomicUsize::new(transient_faults),
                recovered: AtomicBool::new(false),
            }
        }
    }

    impl CheckpointDriver for BusyCheckpointDriver {
        fn checkpoint_batch_limit(&self) -> usize {
            16
        }

        fn pending_total(&self) -> Result<usize> {
            // Drain cleanly once stopped so the worker terminates after recovery.
            Ok(usize::from(!self.signal.is_stopped()))
        }

        fn checkpoint(&self, _batch: usize) -> Result<usize> {
            self.checkpoints.fetch_add(1, Ordering::AcqRel);
            self.signal.wait_backoff(Duration::from_millis(1), false);
            match self.behavior {
                CheckpointBehavior::Progress => Ok(1),
                CheckpointBehavior::Contention => Err(Error::ResourceExhausted(
                    ApprovalJournal::CHECKPOINT_BUSY.into(),
                )),
                CheckpointBehavior::Backpressure => {
                    Err(Error::ResourceExhausted("memory budget".into()))
                }
            }
        }

        fn require_healthy(&self) -> Result<()> {
            if self.healthy.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(Error::OutcomeUnknown("fenced".into()))
            }
        }

        fn retry_deferred_publications(&self, _now: Instant) {
            self.retry_attempts.fetch_add(1, Ordering::AcqRel);
            if self
                .transient_faults_left
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return;
            }
            self.recovered.store(true, Ordering::Release);
            if self.checkpoints.load(Ordering::Acquire) >= 2 {
                self.signal.signal_stop();
            }
        }

        fn wait_checkpoint(&self, _timeout: Duration) {}
    }

    #[test]
    fn checkpoint_loop_recovers_deferred_publication_under_continuous_checkpoints() {
        for behavior in [
            CheckpointBehavior::Progress,
            CheckpointBehavior::Contention,
            CheckpointBehavior::Backpressure,
        ] {
            let signal = Arc::new(CheckpointSignal::new());
            let driver = BusyCheckpointDriver::new(signal.clone(), behavior, 1);

            run_checkpoint_loop(&driver, &signal, Duration::from_millis(5)).unwrap();
            assert!(driver.recovered.load(Ordering::Acquire));
            assert!(driver.retry_attempts.load(Ordering::Acquire) >= 2);
            assert!(driver.checkpoints.load(Ordering::Acquire) >= 2);
        }
    }

    #[test]
    fn checkpoint_loop_fails_closed_when_unhealthy_under_continuous_checkpoints() {
        let signal = Arc::new(CheckpointSignal::new());
        let driver = BusyCheckpointDriver::new(signal.clone(), CheckpointBehavior::Progress, 0);
        driver.healthy.store(false, Ordering::Release);

        assert!(matches!(
            run_checkpoint_loop(&driver, &signal, Duration::from_millis(5)),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(driver.retry_attempts.load(Ordering::Acquire), 0);
        assert_eq!(driver.checkpoints.load(Ordering::Acquire), 0);
    }

    fn open_router(dir: &tempfile::TempDir) -> Result<pool::MicroStoreRouter> {
        use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
        MicroStoreRouter::open_with_image_capacity(
            MicroStoreConfig::default(),
            vec![DiskSpec {
                disk_id: "approval".into(),
                control_path: dir.path().join("disk"),
                devices: vec![],
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }],
            16 << 20,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    }

    #[test]
    fn supervisor_refuses_reopen_after_nonzero_shard_drain_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut starts = 0;
        let result = crate::supervise(
            || {
                starts += 1;
                open_router(&dir)
            },
            |_| Ok(crate::Stop::JournalFenced),
            |_| panic!("expected fenced shutdown"),
            |router| {
                let shards = router.shards();
                // Pin readers until drain returns so the timeout is deterministic.
                let _pins = [shards[1].snapshot()?, shards[3].snapshot()?];
                let result = crate::runtime::drain_shards(&router, Duration::ZERO, None);
                assert!(shards.iter().all(|shard| shard.is_draining()));
                result
            },
        );
        assert_eq!(starts, 1);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("shard 1 (resource_exhausted)"), "{error}");
        assert!(error.contains("shard 3 (resource_exhausted)"), "{error}");
        assert!(!error.contains("shard 0"), "{error}");
        Ok(())
    }

    fn fence_projection(runtime: &Runtime, term: u64) -> Result<()> {
        use contracts::replication::encode_shard_route;
        use volume::journal::approval::ReplicatedRecord;

        // Advance one proof before failing the routed projection. A partial
        // projection must fence even though the hook returned a conflict.
        runtime.set_shard_project_hook(Arc::new(|_| {
            Err(Error::conflict(String::from(
                "secret-token object-key private-payload",
            )))
        }));
        let order = runtime.append_leadership_barrier(term)? + 1;
        let mutation =
            encode_shard_route(3, model::binary::Magic::VolumeApprovalBarrier.as_bytes());
        runtime.append_replicated_batch(&[ReplicatedRecord {
            order,
            epoch: 1,
            term,
            origin_incarnation: [7; 16],
            origin_sequence: 1,
            mutation: &mutation,
            payload: &[],
        }])?;
        assert!(matches!(
            runtime.project_through(order),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(matches!(
            runtime.require_writable(),
            Err(Error::OutcomeUnknown(_))
        ));

        assert_eq!(runtime.journal_failure().unwrap().operation, "project_log");
        Ok(())
    }

    #[test]
    fn journal_fence_requires_reopen_before_worker_restart() -> Result<()> {
        use pool::MicroStoreRouter;
        let dir = tempfile::tempdir()?;
        let start = |router: &MicroStoreRouter| {
            let shards = router.shards();
            assert_eq!(shards.len(), 4);
            ApprovalWorkers::start(
                &shards
                    .iter()
                    .map(|s| (s.owner.as_ref(), 2))
                    .collect::<Vec<_>>(),
            )
        };
        let capture = model::log::LogCapture::new(model::log::LogLevel::Error);

        let router = open_router(&dir)?;
        let mut workers = start(&router)?;
        let shards = router.shards();
        fence_projection(shards[0].runtime(), 1)?;
        assert!(workers.journal_fenced());
        workers.stop_and_join()?;
        assert!(workers.has_failed());
        let logs = capture.snapshot();
        let mut diagnostics = logs.lines().filter(|line| {
            line.contains("shared approval worker failed") && line.contains("project_log")
        });
        let diagnostic = diagnostics.next().expect("missing original failure");
        assert!(diagnostic.contains("gamja-apv-"));
        assert!(diagnostic.contains("shard_id"));
        assert!(diagnostic.contains("conflict"));
        for private in ["secret-token", "object-key", "private-payload"] {
            assert!(!logs.contains(private));
        }
        assert!(diagnostics.next().is_none(), "duplicate failure diagnostic");
        let failure = workers.failed.0.get().unwrap();
        assert!(
            matches!(failure, Error::Conflict(message) if message == "secret-token object-key private-payload")
        );
        shards[3].owner.runtime().require_healthy()?;
        assert!(matches!(start(&router), Err(Error::OutcomeUnknown(_))));

        crate::runtime::drain_shards(&router, Duration::ZERO, None)
    }

    fn check_replica(node: &crate::AgentNode, role: ReplicationRole, value: &[u8]) -> Result<()> {
        use crate::replicated_pair::DEFAULT_TEST_SHARD_COUNT;
        use contracts::storage::{KvBatchOp, encode_tkv1_ops};
        assert_eq!(node.replication_cluster().unwrap().role(), role);
        let primary = role == ReplicationRole::Primary;
        let router = node.microstore_router();
        let shards = router.shards();
        assert_eq!(shards.len(), DEFAULT_TEST_SHARD_COUNT);
        for shard in shards.iter() {
            let mut key = b"\x82ops/snap_sched/fence-".to_vec();
            key.extend_from_slice(&shard.shard_id.to_be_bytes());
            let encoded = encode_tkv1_ops(
                [KvBatchOp::Put(
                    &key,
                    if primary { value } else { b"denied" },
                )],
                128,
            )?;
            let write = shard
                .kv_durability()
                .commit_kv_ops(u64::from(shard.shard_id) + 1, &encoded);
            if primary {
                assert!(write?);
                shard.runtime().read_fence()?;
            } else {
                assert!(matches!(write, Err(Error::Conflict(_))), "{write:?}");
            }
            assert_eq!(shard.snapshot()?.get(&key)?.as_deref(), Some(value));
        }
        Ok(())
    }

    mod durability {
        use super::*;
        #[test]
        fn fenced_agent_replays_after_live_demotion_and_process_restart() -> Result<()> {
            let result = run_fenced_agent();
            if result.is_err() {
                volume::durability::report(volume::durability::Failure::Test);
            }
            result
        }
    }

    fn run_fenced_agent() -> Result<()> {
        use crate::{
            AgentNode, Stop,
            config::ReplicationRole::{Follower, Primary},
            replicated_pair::{K4ReplicatedAgentPair, gid},
        };
        use contracts::{agent::PromoteTermRequest, replication::AuthorityTerm};

        const ROOT: &str = "FENCED_AGENT_TEST_ROOT";
        let Some(root) = std::env::var_os(ROOT) else {
            let dir = tempfile::tempdir()?;
            let status = std::process::Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg("lifecycle::approval::tests::durability::fenced_agent_replays_after_live_demotion_and_process_restart")
                .arg("--nocapture")
                .env(ROOT, dir.path())
                .env("TMPDIR", dir.path())
                .status()?;
            assert!(status.success());
            // The peer has exited. Only local durable term and journal state can
            // keep this stale Primary fenced and supply the committed values.
            let cfg = crate::AgentConfig::read(&dir.path().join("primary.toml"))?;
            let node = AgentNode::start(cfg)?;
            check_replica(&node, Follower, b"after-reopen")?;
            return node.shutdown();
        };
        let root = std::path::Path::new(&root);
        let mut pair = K4ReplicatedAgentPair::start_in(root, "fenced", 27, 1, false)?;
        let cfg = pair.primary_cfg.clone();
        model::fs::atomic_write(
            &root.join("primary.toml"),
            toml::to_string(&cfg).unwrap().as_bytes(),
            Some(0o600),
        )?;
        let mut first = pair.primary.take();
        let mut starts = 0;
        let mut committed = None;
        crate::supervise(
            || {
                starts += 1;
                match first.take() {
                    Some(node) => Ok(node),
                    None => AgentNode::start(cfg.clone()),
                }
            },
            |node| {
                assert_eq!(node.rpc_addr(), cfg.network.rpc_bind);
                let runtime = node.pool_runtime().unwrap();
                if let Some(order) = committed {
                    assert!(runtime.journal_failure().is_none());
                    assert_eq!(runtime.projected_order(), order);
                    assert_eq!(runtime.last_order(), order + 2);
                    check_replica(node, Follower, b"original")?;
                    check_replica(pair.follower(), Primary, b"after-reopen")?;
                    check_replica(node, Follower, b"after-reopen")?;
                    return Ok(Stop::Shutdown);
                }
                check_replica(node, Primary, b"original")?;
                check_replica(pair.follower(), Follower, b"original")?;
                pair.follower()
                    .replication_cluster()
                    .unwrap()
                    .promote_term(PromoteTermRequest {
                        group: gid(27),
                        new_term: AuthorityTerm(2),
                        min_required_order: runtime.projected_order(),
                        peers: vec![],
                        force_subquorum: false,
                    })?;
                check_replica(node, Follower, b"original")?;
                // Simulate a partial projection of a stale term-1 suffix. Only
                // the prefix committed by quorum may be visible on reopen.
                committed = Some(runtime.projected_order());
                fence_projection(&runtime, 1)?;
                crate::serve_owner(node)
            },
            AgentNode::shutdown,
            AgentNode::shutdown_for_reopen,
        )?;
        assert_eq!(starts, 2);
        pair.shutdown()
    }
}
