//! Dedicated per-plane bounded blocking executors for `gamja-gw-kvstore`.
//!
//! Isolates Control-Plane blocking work (HTTP control store mutations/queries,
//! Bearer IAM authorization, and RESP Control commands) from Data-Plane blocking
//! work (RESP Data engine commands) on completely independent OS worker pools so
//! neither plane can saturate the other's execution threads or Tokio's shared
//! blocking pool.

use gateway_kit::plane::PlaneClass;
use model::Result;
use std::{fmt, sync::Arc};
use tokio::{
    runtime::{Builder, Runtime},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};

/// Failure returned when a plane blocking worker panics or the pool is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorError {
    Closed,
    Panicked,
}

impl fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("plane blocking executor closed"),
            Self::Panicked => f.write_str("plane blocking worker panicked"),
        }
    }
}

impl std::error::Error for ExecutorError {}

struct BlockingPool {
    workers: usize,
    runtime: Option<Runtime>,
}

impl BlockingPool {
    fn new(label: &'static str, workers: usize) -> Result<Arc<Self>> {
        let runtime = Builder::new_current_thread()
            .max_blocking_threads(workers)
            .thread_name(format!("kv-{label}"))
            .build()?;
        Ok(Arc::new(Self {
            workers,
            runtime: Some(runtime),
        }))
    }

    fn spawn<T, F>(self: &Arc<Self>, f: F) -> std::result::Result<JoinHandle<T>, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let runtime = self.runtime.as_ref().ok_or(ExecutorError::Closed)?;
        // Keep the runtime alive for queued and running jobs, even if the
        // caller drops both the join handle and the plane executors.
        let pool = Arc::clone(self);
        Ok(runtime.spawn_blocking(move || {
            let result = f();
            drop(pool);
            result
        }))
    }

    async fn run<T, F>(self: &Arc<Self>, f: F) -> std::result::Result<T, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.spawn(f)?.await.map_err(|error| {
            if error.is_panic() {
                ExecutorError::Panicked
            } else {
                ExecutorError::Closed
            }
        })
    }
}

impl Drop for BlockingPool {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Separate bounded blocking worker pools for `Control` and `Data` planes.
pub struct PlaneExecutors {
    control: Arc<BlockingPool>,
    data: Arc<BlockingPool>,
    data_slots: Arc<Semaphore>,
}

/// Capacity for one blocking Data job, held through completion of the job.
pub(crate) struct DataWorkerReservation<'a> {
    pool: &'a Arc<BlockingPool>,
    slot: OwnedSemaphorePermit,
}

impl DataWorkerReservation<'_> {
    pub(crate) async fn run<T, F>(self, f: F) -> std::result::Result<T, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let Self { pool, slot } = self;
        pool.run(move || {
            let _slot = slot;
            f()
        })
        .await
    }
}

impl PlaneExecutors {
    /// Partition `max_blocking_workers` across dedicated Control and Data worker pools.
    ///
    /// Guarantees at least one dedicated worker thread for each plane even when
    /// `max_blocking_workers` is minimal.
    pub fn new(max_blocking_workers: usize) -> Result<Arc<Self>> {
        let control_workers = (max_blocking_workers / 4).max(1);
        let data_workers = max_blocking_workers.saturating_sub(control_workers).max(1);
        let control = BlockingPool::new("cp", control_workers)?;
        let data = BlockingPool::new("dp", data_workers)?;
        Ok(Arc::new(Self {
            control,
            data,
            data_slots: Arc::new(Semaphore::new(data_workers)),
        }))
    }

    #[must_use]
    pub fn control_workers(&self) -> usize {
        self.control.workers
    }

    #[must_use]
    pub fn data_workers(&self) -> usize {
        self.data.workers
    }

    /// Reserve immediate Data worker capacity before starting time-sensitive work.
    pub(crate) fn try_reserve_data_worker(&self) -> Option<DataWorkerReservation<'_>> {
        let slot = Arc::clone(&self.data_slots).try_acquire_owned().ok()?;
        Some(DataWorkerReservation {
            pool: &self.data,
            slot,
        })
    }

    /// Execute a blocking closure on the dedicated worker pool for `class`.
    pub async fn run<T, F>(&self, class: PlaneClass, f: F) -> std::result::Result<T, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        match class {
            PlaneClass::Control => self.control.run(f).await,
            PlaneClass::Data => {
                // Queue before submission so engine work cannot occupy a reserved slot.
                let slot = Arc::clone(&self.data_slots)
                    .acquire_owned()
                    .await
                    .map_err(|_| ExecutorError::Closed)?;
                DataWorkerReservation {
                    pool: &self.data,
                    slot,
                }
                .run(f)
                .await
            }
        }
    }

    /// Execute a blocking closure on the dedicated worker pool for `class` while owning
    /// `permit` inside the worker closure until `f` actually completes.
    ///
    /// Once submitted, the worker holds `permit` until `f` finishes (or unwinds) even
    /// if the awaiting async future is dropped or cancelled, preventing premature
    /// release during graceful drain.
    pub async fn run_with_permit<P, T, F>(
        &self,
        class: PlaneClass,
        permit: P,
        f: F,
    ) -> std::result::Result<(T, P), ExecutorError>
    where
        P: Send + 'static,
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.run(class, move || (f(), permit)).await
    }
}
