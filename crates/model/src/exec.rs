#![forbid(unsafe_code)]
//! Bounded, deadlock-free scoped fan-out executor (`FanoutPool`).
//!
//! Replaces ad-hoc per-request `std::thread::scope` / `std::thread::spawn` calls on
//! hot paths so concurrent multi-partition or multi-shard requests stay bounded to a
//! fixed set of pre-warmed worker threads (`gamja-fanout-{idx}`).
//!
//! Deadlock freedom on nested fan-outs is guaranteed by caller-runs and active
//! work-helping: the calling thread executes item `0` inline, runs any overflow items
//! inline when the bounded queue is full, and drains queued jobs (`help_one`) before
//! parking on the batch completion condition variable.

use crate::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, OnceLock},
    thread::{self, JoinHandle},
};

const MIN_DEFAULT_WORKERS: usize = 4;
const MAX_DEFAULT_WORKERS: usize = 64;
const MAX_WORKERS: usize = 128;
const QUEUE_MULTIPLIER: usize = 16;
const PANIC_MESSAGE: &str = "fanout task panicked";

type Job = Box<dyn FnOnce() + Send + 'static>;

enum SlotOutcome<R> {
    Ready(R),
    Panicked,
}

struct QueueState {
    jobs: VecDeque<Job>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<QueueState>,
    work_cv: Condvar,
    max_queue_len: usize,
}

struct BatchInner<R> {
    slots: Vec<Option<SlotOutcome<R>>>,
    remaining: usize,
}

struct BatchState<R> {
    inner: Mutex<BatchInner<R>>,
    done_cv: Condvar,
}

impl<R> BatchState<R> {
    fn new(len: usize) -> Self {
        let mut slots = Vec::with_capacity(len);
        slots.resize_with(len, || None);
        Self {
            inner: Mutex::new(BatchInner {
                slots,
                remaining: len,
            }),
            done_cv: Condvar::new(),
        }
    }

    fn complete(&self, idx: usize, outcome: SlotOutcome<R>) {
        let mut inner = self.inner.lock();
        inner.slots[idx] = Some(outcome);
        inner.remaining -= 1;
        let all_done = inner.remaining == 0;
        drop(inner);
        if all_done {
            self.done_cv.notify_one();
        }
    }
}

struct SingleState<R> {
    outcome: Mutex<Option<SlotOutcome<R>>>,
    done_cv: Condvar,
}

impl<R> SingleState<R> {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            done_cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: SlotOutcome<R>) {
        let mut guard = self.outcome.lock();
        *guard = Some(outcome);
        drop(guard);
        self.done_cv.notify_one();
    }
}

/// Bounded pre-warmed worker pool for parallel fan-out across partitions, shards, and search legs.
pub struct FanoutPool {
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
    max_workers: usize,
}

impl FanoutPool {
    /// Creates a bounded pool with `max_workers` pre-warmed worker threads (clamped to `1..=128`).
    pub fn new(max_workers: usize) -> Self {
        let max_workers = max_workers.clamp(1, MAX_WORKERS);
        let max_queue_len = max_workers.saturating_mul(QUEUE_MULTIPLIER);
        Self::with_queue_capacity(max_workers, max_queue_len)
    }

    fn with_queue_capacity(max_workers: usize, max_queue_len: usize) -> Self {
        let max_workers = max_workers.clamp(1, MAX_WORKERS);
        let max_queue_len = max_queue_len.max(1);
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(QueueState {
                jobs: VecDeque::with_capacity(max_queue_len.min(256)),
                shutdown: false,
            }),
            work_cv: Condvar::new(),
            max_queue_len,
        });

        let mut workers = Vec::with_capacity(max_workers);
        for idx in 0..max_workers {
            let shared_clone = Arc::clone(&shared);
            let spawn_res = thread::Builder::new()
                .name(format!("gamja-fanout-{idx}"))
                .spawn(move || worker_loop(&shared_clone));
            match spawn_res {
                Ok(handle) => workers.push(handle),
                Err(_) => break,
            }
        }

        Self {
            shared,
            workers,
            max_workers,
        }
    }

    /// Configured maximum worker thread count for this pool.
    #[inline]
    pub fn max_workers(&self) -> usize {
        self.max_workers
    }

    /// Number of worker threads currently alive in this pool.
    #[inline]
    pub fn active_workers(&self) -> usize {
        self.workers.len()
    }

    /// Executes `f` across `items` in parallel on the bounded pool, preserving exact input order.
    ///
    /// - `items.len() == 0`: returns `Ok(Vec::new())` immediately.
    /// - `items.len() == 1`: executes inline on the caller thread with zero queue overhead.
    /// - `items.len() > 1`: enqueues up to `items.len() - 1` jobs, executes `item[0]` (and any
    ///   queue-overflow items) inline on the caller thread, and actively helps drain pending jobs
    ///   while waiting for completion so nested `map` calls never deadlock.
    /// - Any task panic is caught and reported fail-closed as `Err(Error::OutcomeUnknown(_))`.
    pub fn map<T, R, F>(&self, items: Vec<T>, f: F) -> Result<Vec<R>>
    where
        T: Send + 'static,
        R: Send + 'static,
        F: Fn(T) -> R + Send + Sync + 'static,
    {
        let total = items.len();
        if total == 0 {
            return Ok(Vec::new());
        }
        if total == 1 {
            let Some(single) = items.into_iter().next() else {
                return Ok(Vec::new());
            };
            return match catch_unwind(AssertUnwindSafe(move || f(single))) {
                Ok(value) => Ok(vec![value]),
                Err(_) => Err(Error::outcome_unknown(PANIC_MESSAGE)),
            };
        }

        let mut iter = items.into_iter().enumerate();
        let Some((first_idx, first_item)) = iter.next() else {
            return Ok(Vec::new());
        };

        let f = Arc::new(f);
        let batch = Arc::new(BatchState::new(total));
        let mut overflow = Vec::new();
        let mut enqueued = 0usize;

        if self.workers.is_empty() {
            overflow.extend(iter);
        } else {
            let mut queue = self.shared.queue.lock();
            for (idx, item) in iter {
                if queue.jobs.len() < self.shared.max_queue_len {
                    let f_clone = Arc::clone(&f);
                    let batch_clone = Arc::clone(&batch);
                    queue.jobs.push_back(Box::new(move || {
                        run_batch_slot(idx, item, f_clone, &batch_clone);
                    }));
                    enqueued += 1;
                } else {
                    overflow.push((idx, item));
                }
            }
            drop(queue);
            if enqueued >= self.workers.len() {
                self.shared.work_cv.notify_all();
            } else {
                for _ in 0..enqueued {
                    self.shared.work_cv.notify_one();
                }
            }
        }

        run_batch_slot(first_idx, first_item, Arc::clone(&f), &batch);
        for (idx, item) in overflow {
            run_batch_slot(idx, item, Arc::clone(&f), &batch);
        }
        drop(f);

        self.wait_for_batch(&batch);
        collect_batch_results(&batch)
    }

    /// Runs `left` on the caller thread concurrently with `right` on a bounded pool worker.
    ///
    /// Because `left` always runs inline on the caller thread, it may borrow non-`'static`
    /// caller state (such as thread-local scratch buffers or request references) without cloning.
    /// While waiting for `right`, the caller helps drain queued jobs so nested calls never deadlock.
    pub fn join<A, B, FA, FB>(&self, left: FA, right: FB) -> Result<(A, B)>
    where
        FA: FnOnce() -> A,
        FB: FnOnce() -> B + Send + 'static,
        B: Send + 'static,
    {
        let single = Arc::new(SingleState::new());
        let mut inline_right = None;

        if self.workers.is_empty() {
            inline_right = Some(right);
        } else {
            let mut queue = self.shared.queue.lock();
            if queue.jobs.len() < self.shared.max_queue_len {
                let single_clone = Arc::clone(&single);
                queue.jobs.push_back(Box::new(move || {
                    let outcome = match catch_unwind(AssertUnwindSafe(right)) {
                        Ok(value) => SlotOutcome::Ready(value),
                        Err(_) => SlotOutcome::Panicked,
                    };
                    single_clone.complete(outcome);
                }));
                drop(queue);
                self.shared.work_cv.notify_one();
            } else {
                drop(queue);
                inline_right = Some(right);
            }
        }

        let left_outcome = catch_unwind(AssertUnwindSafe(left));

        let right_outcome = if let Some(right_fn) = inline_right {
            match catch_unwind(AssertUnwindSafe(right_fn)) {
                Ok(value) => SlotOutcome::Ready(value),
                Err(_) => SlotOutcome::Panicked,
            }
        } else {
            self.wait_for_single(&single)
        };

        match (left_outcome, right_outcome) {
            (Ok(a), SlotOutcome::Ready(b)) => Ok((a, b)),
            _ => Err(Error::outcome_unknown(PANIC_MESSAGE)),
        }
    }

    /// Pops and runs one pending job (LIFO for caller locality) to guarantee nested progress.
    fn help_one(&self) -> bool {
        let job = {
            let mut queue = self.shared.queue.lock();
            queue.jobs.pop_back()
        };
        if let Some(job) = job {
            job();
            true
        } else {
            false
        }
    }

    fn wait_for_batch<R>(&self, batch: &BatchState<R>) {
        let mut inner = batch.inner.lock();
        while inner.remaining > 0 {
            drop(inner);
            if self.help_one() {
                inner = batch.inner.lock();
                continue;
            }
            inner = batch.inner.lock();
            if inner.remaining > 0 {
                batch.done_cv.wait(&mut inner);
            }
        }
    }

    fn wait_for_single<R>(&self, single: &SingleState<R>) -> SlotOutcome<R> {
        let mut guard = single.outcome.lock();
        loop {
            if let Some(outcome) = guard.take() {
                return outcome;
            }
            drop(guard);
            if self.help_one() {
                guard = single.outcome.lock();
                continue;
            }
            guard = single.outcome.lock();
            if guard.is_none() {
                single.done_cv.wait(&mut guard);
            }
        }
    }
}

impl Drop for FanoutPool {
    fn drop(&mut self) {
        {
            let mut queue = self.shared.queue.lock();
            queue.shutdown = true;
            self.shared.work_cv.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn run_batch_slot<T, R, F>(idx: usize, item: T, f: Arc<F>, batch: &BatchState<R>)
where
    F: Fn(T) -> R,
{
    let outcome = match catch_unwind(AssertUnwindSafe(move || {
        let value = f(item);
        drop(f);
        value
    })) {
        Ok(value) => SlotOutcome::Ready(value),
        Err(_) => SlotOutcome::Panicked,
    };
    batch.complete(idx, outcome);
}

fn collect_batch_results<R>(batch: &BatchState<R>) -> Result<Vec<R>> {
    let mut inner = batch.inner.lock();
    let mut out = Vec::with_capacity(inner.slots.len());
    for slot in inner.slots.iter_mut() {
        match slot.take() {
            Some(SlotOutcome::Ready(value)) => out.push(value),
            Some(SlotOutcome::Panicked) | None => {
                return Err(Error::outcome_unknown(PANIC_MESSAGE));
            }
        }
    }
    Ok(out)
}

fn worker_loop(shared: &PoolShared) {
    loop {
        let job = {
            let mut queue = shared.queue.lock();
            loop {
                if let Some(job) = queue.jobs.pop_front() {
                    break Some(job);
                }
                if queue.shutdown {
                    break None;
                }
                shared.work_cv.wait(&mut queue);
            }
        };
        let Some(job) = job else {
            return;
        };
        // Double fence so even an unexpected panic outside a slot closure never kills the worker.
        let _ = catch_unwind(AssertUnwindSafe(job));
    }
}

fn resolve_default_worker_count() -> usize {
    if let Ok(raw) = std::env::var(crate::env::FANOUT_WORKERS)
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed > 0
    {
        return parsed.clamp(1, MAX_WORKERS);
    }
    let parallelism =
        thread::available_parallelism().map_or(MIN_DEFAULT_WORKERS, NonZeroUsize::get);
    parallelism
        .saturating_mul(2)
        .clamp(MIN_DEFAULT_WORKERS, MAX_DEFAULT_WORKERS)
}

static GLOBAL_FANOUT_POOL: OnceLock<FanoutPool> = OnceLock::new();

/// Returns the lazily pre-warmed process-wide bounded fan-out executor.
pub fn global_fanout_pool() -> &'static FanoutPool {
    GLOBAL_FANOUT_POOL.get_or_init(|| FanoutPool::new(resolve_default_worker_count()))
}

