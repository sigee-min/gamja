//! Micro-batched SPFresh query fusion (GEMV -> GEMM) with 0-wait low-concurrency bypass.

#![forbid(unsafe_code)]

use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

use super::{
    CentroidDirectory, PostingListId,
    cascade::CascadeStats,
    list::PostingList,
    search::{ProbePlan, SearchHit, SearchScratch, search_planned},
};
use crate::{Error, Result};

const MAX_BATCH_SIZE: usize = 32;
const BATCH_WINDOW_US: u64 = 350;

/// Telemetry counters recorded by [`MicroBatchFusion`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroBatchStats {
    /// Queries accepted by the scheduler.
    pub total_queries: u64,
    /// Queries dispatched individually, including queued batches of one.
    pub bypassed_count: u64,
    /// Dispatched batches containing at least two queries.
    pub fused_batches: u64,
    /// Queries dispatched in fused batches.
    pub fused_queries: u64,
}

type BatchItemResult = Result<(Vec<SearchHit>, usize, CascadeStats)>;

struct PendingRequest {
    ticket: u64,
    plan: super::search::QueuedPlan,
    allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
}

struct QueueState {
    in_flight: bool,
    next_ticket: u64,
    waiting: VecDeque<PendingRequest>,
    completed: model::IntHashMap<u64, BatchItemResult>,
    stats: MicroBatchStats,
}

struct SlotGuard<'a> {
    state: &'a Mutex<QueueState>,
    cv: &'a Condvar,
    active: bool,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self.state.lock();
            guard.in_flight = false;
            self.cv.notify_all();
        }
    }
}

/// Thread-safe coalescer that dispatches queued queries within the configured cap and wait window.
/// A query arriving at an idle scheduler runs immediately. Queued queries dispatch together up to
/// the cap, and batches of at least two queries use fused execution.
pub struct MicroBatchFusion {
    state: Mutex<QueueState>,
    cv: Condvar,
}

impl Default for MicroBatchFusion {
    fn default() -> Self {
        Self {
            state: Mutex::new(QueueState {
                in_flight: false,
                next_ticket: 0,
                waiting: VecDeque::new(),
                completed: model::IntHashMap::default(),
                stats: MicroBatchStats::default(),
            }),
            cv: Condvar::new(),
        }
    }
}

impl MicroBatchFusion {
    /// Returns a snapshot of accumulated [`MicroBatchStats`].
    pub fn stats(&self) -> MicroBatchStats {
        let guard = self.state.lock();
        guard.stats
    }

    /// Schedule an already validated query without rescoring its centroids.
    ///
    /// When the execution slot is free and no other query is queued, bypasses batch waiting
    /// immediately (`0us` wait, `bypassed_count += 1`).
    pub fn search_planned<L, R>(
        &self,
        plan: ProbePlan<'_>,
        allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
        load_list: L,
        rerank_fetch: R,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
        R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
    {
        let dir = plan.ctx.dir;
        let mut guard = self.state.lock();
        if !guard.in_flight && guard.waiting.is_empty() {
            guard.in_flight = true;
            guard.stats.total_queries += 1;
            guard.stats.bypassed_count += 1;
            drop(guard);

            let _slot_guard = SlotGuard {
                state: &self.state,
                cv: &self.cv,
                active: true,
            };
            let mut scratch = SearchScratch::new();
            return search_planned(
                plan,
                |id| allow_id.as_ref().is_none_or(|f| f(id)),
                load_list,
                rerank_fetch,
                &mut scratch,
            );
        }

        let ticket = guard.next_ticket;
        guard.next_ticket = guard.next_ticket.wrapping_add(1);
        guard.stats.total_queries += 1;
        guard.waiting.push_back(PendingRequest {
            ticket,
            plan: plan.into(),
            allow_id,
        });
        self.cv.notify_all();

        loop {
            if let Some(result) = guard.completed.remove(&ticket) {
                return result;
            }
            if !guard.in_flight && guard.waiting.front().is_some_and(|r| r.ticket == ticket) {
                guard.in_flight = true;
                if guard.waiting.len() < MAX_BATCH_SIZE {
                    let deadline = Instant::now() + Duration::from_micros(BATCH_WINDOW_US);
                    while guard.waiting.len() < MAX_BATCH_SIZE {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let wait_res = self
                            .cv
                            .wait_for(&mut guard, deadline.saturating_duration_since(now));
                        if wait_res.timed_out() {
                            break;
                        }
                    }
                }
                let take_n = guard.waiting.len().clamp(1, MAX_BATCH_SIZE);
                let batch: Vec<PendingRequest> = guard.waiting.drain(..take_n).collect();
                if batch.len() == 1 {
                    guard.stats.bypassed_count += 1;
                } else {
                    guard.stats.fused_batches += 1;
                    guard.stats.fused_queries += batch.len() as u64;
                }
                drop(guard);

                let mut slot_guard = SlotGuard {
                    state: &self.state,
                    cv: &self.cv,
                    active: true,
                };
                let batch_res = execute_batch(dir, &batch, load_list, rerank_fetch);
                let mut guard = self.state.lock();
                let leader_res = match batch_res {
                    Ok(mut items) => {
                        let mut iter = items.drain(..);
                        let first = iter
                            .next()
                            .ok_or(Error::Corruption("empty micro-batch result".into()));
                        for (req, item) in batch[1..].iter().zip(iter) {
                            guard.completed.insert(req.ticket, Ok(item));
                        }
                        first
                    }
                    Err(err) => {
                        for req in &batch[1..] {
                            guard.completed.insert(req.ticket, Err(err.duplicate()));
                        }
                        Err(err)
                    }
                };
                guard.in_flight = false;
                slot_guard.active = false;
                self.cv.notify_all();
                return leader_res;
            }
            self.cv.wait(&mut guard);
        }
    }
}

fn execute_batch<L, R>(
    dir: &CentroidDirectory,
    batch: &[PendingRequest],
    load_list: L,
    rerank_fetch: R,
) -> Result<Vec<(Vec<SearchHit>, usize, CascadeStats)>>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let plans = batch
        .iter()
        .map(|req| {
            let plan = req.plan.bind(dir)?;
            Ok(super::batch::PlannedQuery {
                plan,
                allow_id: req
                    .allow_id
                    .as_deref()
                    .map(|f| f as &(dyn Fn(u64) -> bool + Sync)),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    super::batch::execute_plans(dir, plans, load_list, rerank_fetch)
}
