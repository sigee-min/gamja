//! Cooperative background OS-thread worker lifecycle and supervision.
//!
//! Provides named thread spawning, lock-free cooperative shutdown flags paired with
//! interruptible `Condvar` (and async `Notify`) waits, deterministic LIFO teardown,
//! idempotent `shutdown()` / `Drop`, and panic/error observability.

use model::{Error, JitterSchedule, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    sync::{
        Arc, Once,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

/// Outcome of waiting on a [`ShutdownSignal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// The wait duration elapsed without a shutdown or wake signal.
    TimedOut,
    /// An explicit [`ShutdownSignal::wake`] woke the worker early.
    Woken,
    /// Cooperative shutdown was requested via [`ShutdownSignal::notify_shutdown`].
    Shutdown,
}

impl WaitOutcome {
    /// Returns `true` when cooperative shutdown has been requested.
    pub const fn is_shutdown(self) -> bool {
        matches!(self, Self::Shutdown)
    }
}

#[derive(Debug, Default)]
struct SignalState {
    stopped: bool,
    woken: bool,
}

#[derive(Debug)]
struct SignalInner {
    stop: Arc<AtomicBool>,
    state: Mutex<SignalState>,
    cvar: Condvar,
    async_notify: Notify,
}

/// Shared cooperative shutdown and interruptible wake signal for background workers.
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    inner: Arc<SignalInner>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownSignal {
    /// Create an unsignaled [`ShutdownSignal`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SignalInner {
                stop: Arc::new(AtomicBool::new(false)),
                state: Mutex::new(SignalState::default()),
                cvar: Condvar::new(),
                async_notify: Notify::new(),
            }),
        }
    }

    /// Returns `true` if shutdown has been requested.
    pub fn is_stopped(&self) -> bool {
        self.inner.stop.load(Ordering::Acquire)
    }

    /// Signal cooperative shutdown and wake all waiting threads and async tasks immediately.
    pub fn notify_shutdown(&self) {
        self.inner.stop.store(true, Ordering::Release);
        {
            let mut state = self.inner.state.lock();
            state.stopped = true;
        }
        self.inner.cvar.notify_all();
        self.inner.async_notify.notify_waiters();
    }

    /// Wake a sleeping worker early without requesting shutdown.
    pub fn wake(&self) {
        {
            let mut state = self.inner.state.lock();
            state.woken = true;
        }
        self.inner.cvar.notify_all();
        self.inner.async_notify.notify_waiters();
    }

    /// Wait up to `timeout` for either shutdown, [`Self::wake`], or timeout expiry.
    ///
    /// Loops over spurious OS condvar wakeups until the deadline elapses.
    pub fn wait_timeout(&self, timeout: Duration) -> WaitOutcome {
        if self.is_stopped() {
            return WaitOutcome::Shutdown;
        }
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.state.lock();
        loop {
            if guard.stopped || self.is_stopped() {
                return WaitOutcome::Shutdown;
            }
            if guard.woken {
                guard.woken = false;
                return WaitOutcome::Woken;
            }
            let now = Instant::now();
            if now >= deadline {
                return WaitOutcome::TimedOut;
            }
            let wait_res = self.inner.cvar.wait_until(&mut guard, deadline);
            if guard.stopped || self.is_stopped() {
                return WaitOutcome::Shutdown;
            }
            if guard.woken {
                guard.woken = false;
                return WaitOutcome::Woken;
            }
            if wait_res.timed_out() {
                return WaitOutcome::TimedOut;
            }
        }
    }

    /// Wait up to `interval`, returning `true` to run another cycle or `false` on shutdown.
    pub fn wait_interval(&self, interval: Duration) -> bool {
        !self.wait_timeout(interval).is_shutdown()
    }

    /// Asynchronously wait until [`Self::notify_shutdown`] is triggered.
    pub async fn wait_shutdown_async(&self) {
        loop {
            let notified = self.inner.async_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_stopped() {
                return;
            }
            notified.await;
        }
    }
}

/// Long-running named OS-thread background worker managed by [`SupervisedWorker`].
pub trait BackgroundWorker: Send + 'static {
    /// OS thread name passed to [`std::thread::Builder::name`].
    fn name(&self) -> &str;

    /// Execute the worker loop until `signal` requests shutdown or completion.
    fn run(self: Box<Self>, signal: ShutdownSignal) -> Result<()>;
}

struct WorkerPanicGuard<'a> {
    name: &'a str,
    failed: &'a AtomicBool,
    finished: &'a AtomicBool,
    armed: bool,
}

impl<'a> WorkerPanicGuard<'a> {
    fn new(name: &'a str, failed: &'a AtomicBool, finished: &'a AtomicBool) -> Self {
        Self {
            name,
            failed,
            finished,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WorkerPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.failed.store(true, Ordering::Release);
            model::log::error(
                "gamja",
                "background worker panicked",
                &[model::log::Field::str("worker", self.name)],
            );
        }
        self.finished.store(true, Ordering::Release);
    }
}

type ShutdownHook = Arc<dyn Fn() + Send + Sync>;

/// Owning lifecycle handle for a single named background OS-thread worker.
pub struct SupervisedWorker {
    name: String,
    signal: ShutdownSignal,
    failed: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    on_shutdown: Option<ShutdownHook>,
    hook_once: Once,
    handle: Mutex<Option<JoinHandle<Result<()>>>>,
}

impl SupervisedWorker {
    /// Spawn a named background worker closure with a fresh [`ShutdownSignal`].
    pub fn spawn<F>(name: impl Into<String>, f: F) -> Result<Self>
    where
        F: FnOnce(ShutdownSignal) -> Result<()> + Send + 'static,
    {
        Self::spawn_with_signal(name, ShutdownSignal::new(), f)
    }

    /// Spawn a named background worker closure using a caller-provided [`ShutdownSignal`].
    pub fn spawn_with_signal<F>(
        name: impl Into<String>,
        signal: ShutdownSignal,
        f: F,
    ) -> Result<Self>
    where
        F: FnOnce(ShutdownSignal) -> Result<()> + Send + 'static,
    {
        let name = name.into();
        let failed = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let thread_name = name.clone();
        let thread_signal = signal.clone();
        let thread_failed = failed.clone();
        let thread_finished = finished.clone();

        let handle = thread::Builder::new().name(name.clone()).spawn(move || {
            let mut panic_guard =
                WorkerPanicGuard::new(&thread_name, &thread_failed, &thread_finished);
            let result = f(thread_signal);
            panic_guard.disarm();
            if let Err(err) = &result {
                thread_failed.store(true, Ordering::Release);
                model::log::error(
                    "gamja",
                    "background worker failed",
                    &[
                        model::log::Field::str("worker", &thread_name),
                        model::log::Field::display("error", err),
                    ],
                );
            }
            result
        })?;

        Ok(Self {
            name,
            signal,
            failed,
            finished,
            on_shutdown: None,
            hook_once: Once::new(),
            handle: Mutex::new(Some(handle)),
        })
    }

    /// Spawn a [`BackgroundWorker`] implementation on a named OS thread.
    pub fn spawn_worker<W: BackgroundWorker>(worker: W) -> Result<Self> {
        let name = worker.name().to_owned();
        let boxed = Box::new(worker);
        Self::spawn(name, move |signal| boxed.run(signal))
    }

    /// Spawn a periodic tick worker that sleeps up to `interval` on [`ShutdownSignal`]
    /// and logs transient tick errors without aborting the loop until shutdown.
    pub fn spawn_periodic<F>(name: impl Into<String>, interval: Duration, tick: F) -> Result<Self>
    where
        F: FnMut() -> Result<()> + Send + 'static,
    {
        Self::spawn_periodic_with_schedule(name, JitterSchedule::new_default(interval), tick)
    }

    fn spawn_periodic_with_schedule<F>(
        name: impl Into<String>,
        mut schedule: JitterSchedule,
        mut tick: F,
    ) -> Result<Self>
    where
        F: FnMut() -> Result<()> + Send + 'static,
    {
        let name = name.into();
        let log_name = name.clone();
        Self::spawn(name, move |signal| {
            let mut next_wait = schedule.initial_phase();
            while signal.wait_interval(next_wait) {
                next_wait = schedule.next_interval();
                if let Err(err) = tick() {
                    model::log::warn(
                        "gamja",
                        "background worker tick skipped",
                        &[
                            model::log::Field::str("worker", &log_name),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
            Ok(())
        })
    }

    /// Attach an idempotent hook invoked once when shutdown begins, before joining.
    pub fn with_on_shutdown<F>(mut self, hook: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_shutdown = Some(Arc::new(hook));
        self
    }

    /// Worker thread name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Cooperative shutdown/wake signal shared with the worker thread.
    pub fn signal(&self) -> &ShutdownSignal {
        &self.signal
    }

    /// Wake the worker early without requesting shutdown.
    pub fn wake(&self) {
        self.signal.wake();
    }

    /// Invoke any shutdown hook once and signal cooperative shutdown without joining.
    pub fn notify_shutdown(&self) {
        if let Some(hook) = &self.on_shutdown {
            self.hook_once.call_once(|| hook());
        }
        self.signal.notify_shutdown();
    }

    /// Returns `true` once the worker thread body has exited (cleanly, with error, or via panic).
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }

    /// Returns `true` if the worker returned an `Err` or panicked.
    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Cooperatively shut down and join the worker thread.
    ///
    /// Safe and idempotent to call multiple times; subsequent calls after the thread has
    /// already been joined return `Ok(())`.
    pub fn shutdown(&self) -> Result<()> {
        self.notify_shutdown();
        let handle = self.handle.lock().take();
        let Some(handle) = handle else {
            return Ok(());
        };
        match handle.join() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                self.failed.store(true, Ordering::Release);
                Err(err)
            }
            Err(_) => {
                self.failed.store(true, Ordering::Release);
                Err(Error::ResourceExhausted(
                    format!("background worker '{}' panicked", self.name).into(),
                ))
            }
        }
    }
}

impl Drop for SupervisedWorker {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Multi-worker lifecycle coordinator with deterministic reverse-registration (LIFO) teardown.
#[derive(Default)]
pub struct TaskSupervisor {
    workers: Mutex<Vec<SupervisedWorker>>,
}

impl TaskSupervisor {
    /// Create an empty [`TaskSupervisor`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an already-spawned [`SupervisedWorker`] under this supervisor.
    pub fn register(&self, worker: SupervisedWorker) {
        self.workers.lock().push(worker);
    }

    /// Spawn and register a named closure worker, returning its [`ShutdownSignal`].
    pub fn spawn<F>(&self, name: impl Into<String>, f: F) -> Result<ShutdownSignal>
    where
        F: FnOnce(ShutdownSignal) -> Result<()> + Send + 'static,
    {
        let worker = SupervisedWorker::spawn(name, f)?;
        let signal = worker.signal().clone();
        self.register(worker);
        Ok(signal)
    }

    /// Spawn and register a named closure worker using a caller-supplied [`ShutdownSignal`].
    pub fn spawn_with_signal<F>(
        &self,
        name: impl Into<String>,
        signal: ShutdownSignal,
        f: F,
    ) -> Result<ShutdownSignal>
    where
        F: FnOnce(ShutdownSignal) -> Result<()> + Send + 'static,
    {
        let worker = SupervisedWorker::spawn_with_signal(name, signal.clone(), f)?;
        self.register(worker);
        Ok(signal)
    }

    /// Spawn and register a [`BackgroundWorker`], returning its [`ShutdownSignal`].
    pub fn spawn_worker<W: BackgroundWorker>(&self, worker: W) -> Result<ShutdownSignal> {
        let supervised = SupervisedWorker::spawn_worker(worker)?;
        let signal = supervised.signal().clone();
        self.register(supervised);
        Ok(signal)
    }

    /// Spawn and register a periodic worker, returning its [`ShutdownSignal`].
    pub fn spawn_periodic<F>(
        &self,
        name: impl Into<String>,
        interval: Duration,
        tick: F,
    ) -> Result<ShutdownSignal>
    where
        F: FnMut() -> Result<()> + Send + 'static,
    {
        let worker = SupervisedWorker::spawn_periodic(name, interval, tick)?;
        let signal = worker.signal().clone();
        self.register(worker);
        Ok(signal)
    }

    /// Number of currently registered workers not yet drained by [`Self::shutdown`].
    pub fn len(&self) -> usize {
        self.workers.lock().len()
    }

    /// Returns `true` when no workers are awaiting shutdown.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if any registered worker has returned an error or panicked.
    pub fn has_failed(&self) -> bool {
        self.workers.lock().iter().any(SupervisedWorker::has_failed)
    }

    /// Signal cooperative shutdown to all registered workers without joining yet.
    pub fn notify_shutdown(&self) {
        let workers = self.workers.lock();
        for worker in workers.iter().rev() {
            worker.notify_shutdown();
        }
    }

    /// Shut down and join all registered workers in deterministic reverse-registration (LIFO) order.
    ///
    /// Always attempts to shut down every worker even if an earlier one fails or panics,
    /// returning the first observed error. Safe and idempotent to call multiple times.
    pub fn shutdown(&self) -> Result<()> {
        let mut workers = {
            let mut guard = self.workers.lock();
            std::mem::take(&mut *guard)
        };
        let mut failure = None;
        while let Some(worker) = workers.pop() {
            if let Err(err) = worker.shutdown()
                && failure.is_none()
            {
                failure = Some(err);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for TaskSupervisor {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

