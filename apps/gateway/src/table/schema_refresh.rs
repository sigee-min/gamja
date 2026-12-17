//! Bounded synchronous singleflight coalescer for table-schema mismatch refreshes.
//!
//! Coalesces concurrent schema-mismatch refreshes per table name on `spawn_blocking`
//! worker threads without holding any lock across controller RPCs. Uses a bounded
//! post-refresh cooldown cache so stale-schema callers converge on the refreshed
//! schema with zero duplicate controller RPCs while avoiding cooldown poisoning on
//! transient RPC errors or leader unwinds.

use crate::table::error::{DynamoError, DynamoErrorCode};
use contracts::table::TableSchema;
use parking_lot::{Condvar, Mutex};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

/// Cooldown window after a definitive schema refresh outcome (`Refreshed` or `NotFound`).
pub(crate) const SCHEMA_MISMATCH_REFRESH_COOLDOWN: Duration = Duration::from_secs(1);

/// Maximum time a follower thread waits for an in-flight leader refresh before failing open to `None`.
const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
enum CooldownOutcome {
    Refreshed(Arc<TableSchema>),
    NotFound,
}

struct CooldownEntry {
    outcome: CooldownOutcome,
    expires_at: Instant,
}

/// Outcome returned by [`SchemaRefreshCoalescer::refresh_outcome`].
pub(crate) enum RefreshResult {
    /// Fresh schema returned from the leader RPC or cooldown cache.
    Refreshed(Arc<TableSchema>),
    /// Table was definitively reported `NotFound` within the cooldown window.
    NotFoundCooldown,
    /// In-flight refresh was fenced by a concurrent DDL invalidation and must not be cached.
    Fenced,
    /// Coalescer bypassed (waiter timed out, leader errored, or in-flight table cap reached).
    Bypassed,
}

enum InflightOutcome {
    Pending,
    Refreshed(Arc<TableSchema>),
    Fenced,
    Failed,
}

struct InflightCell {
    outcome: Mutex<InflightOutcome>,
    cv: Condvar,
}

impl InflightCell {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(InflightOutcome::Pending),
            cv: Condvar::new(),
        }
    }

    fn publish(&self, outcome: InflightOutcome) {
        let mut guard = self.outcome.lock();
        *guard = outcome;
        self.cv.notify_all();
    }
}

struct CoalescerState {
    inflight: HashMap<String, Arc<InflightCell>>,
    cooldown: HashMap<String, CooldownEntry>,
    generations: HashMap<String, u64>,
    next_gen: u64,
    floor_gen: u64,
}

impl CoalescerState {
    fn new() -> Self {
        Self {
            inflight: HashMap::new(),
            cooldown: HashMap::new(),
            generations: HashMap::new(),
            next_gen: 1,
            floor_gen: 0,
        }
    }

    fn current_generation(&self, table_name: &str) -> u64 {
        self.generations
            .get(table_name)
            .copied()
            .unwrap_or(self.floor_gen)
    }

    fn bump_generation(&mut self, table_name: &str, max_entries: usize) {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let next = self.next_gen;
        if !self.generations.contains_key(table_name) && self.generations.len() >= max_entries {
            self.floor_gen = next;
            self.generations.clear();
        } else {
            self.generations.insert(table_name.to_owned(), next);
        }
    }

    fn get_cooldown(&mut self, table_name: &str, now: Instant) -> Option<CooldownOutcome> {
        let expired = match self.cooldown.get(table_name) {
            Some(entry) if now < entry.expires_at => return Some(entry.outcome.clone()),
            Some(_) => true,
            None => false,
        };
        if expired {
            self.cooldown.remove(table_name);
        }
        None
    }

    fn insert_cooldown(
        &mut self,
        table_name: String,
        outcome: CooldownOutcome,
        now: Instant,
        ttl: Duration,
        max_entries: usize,
    ) {
        if !self.cooldown.contains_key(&table_name) && self.cooldown.len() >= max_entries {
            self.cooldown.retain(|_, entry| now < entry.expires_at);
            if self.cooldown.len() >= max_entries
                && let Some(oldest_key) = self
                    .cooldown
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
            {
                self.cooldown.remove(&oldest_key);
            }
        }
        self.cooldown.insert(
            table_name,
            CooldownEntry {
                outcome,
                expires_at: now + ttl,
            },
        );
    }

    fn remove_inflight_if_same(&mut self, table_name: &str, cell: &Arc<InflightCell>) {
        let matches = self
            .inflight
            .get(table_name)
            .is_some_and(|existing| Arc::ptr_eq(existing, cell));
        if matches {
            self.inflight.remove(table_name);
        }
    }
}

enum DispatchPlan {
    Wait(Arc<InflightCell>),
    CooldownHit(CooldownOutcome),
    CapacityFull,
    Leader {
        cell: Arc<InflightCell>,
        generation: u64,
    },
}

/// Bounded synchronous singleflight coalescer + TTL cooldown cache for schema refreshes.
pub(crate) struct SchemaRefreshCoalescer {
    state: Mutex<CoalescerState>,
    max_entries: usize,
    cooldown_ttl: Duration,
    wait_timeout: Duration,
}

impl SchemaRefreshCoalescer {
    pub(crate) fn new(max_entries: usize, cooldown_ttl: Duration) -> Self {
        Self::with_wait_timeout(max_entries, cooldown_ttl, DEFAULT_WAIT_TIMEOUT)
    }

    pub(crate) fn with_wait_timeout(
        max_entries: usize,
        cooldown_ttl: Duration,
        wait_timeout: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(CoalescerState::new()),
            max_entries: max_entries.max(1),
            cooldown_ttl,
            wait_timeout,
        }
    }

    /// Clear any cached cooldown entry, fence any in-flight refresh, and detach it so
    /// post-DDL callers start a fresh flight (e.g. after local `CreateTable`/`DeleteTable`).
    pub(crate) fn invalidate(&self, table_name: &str) {
        let detached = {
            let mut state = self.state.lock();
            state.cooldown.remove(table_name);
            state.bump_generation(table_name, self.max_entries);
            state.inflight.remove(table_name)
        };
        if let Some(cell) = detached {
            cell.publish(InflightOutcome::Fenced);
        }
    }

    /// Coalesce a cold cache-miss fetch for `table_name` with any active in-flight refresh
    /// without reading or populating the mismatch cooldown cache.
    pub(crate) fn coalesce_miss<F>(
        &self,
        table_name: &str,
        fetch: F,
    ) -> Result<RefreshResult, DynamoError>
    where
        F: FnOnce() -> Result<Arc<TableSchema>, DynamoError>,
    {
        self.dispatch(table_name, false, fetch)
    }

    /// Coalesce a schema refresh or cache-miss fetch for `table_name`, distinguishing
    /// `Refreshed`, `NotFoundCooldown`, `Fenced`, and `Bypassed` outcomes.
    pub(crate) fn refresh_outcome<F>(
        &self,
        table_name: &str,
        fetch: F,
    ) -> Result<RefreshResult, DynamoError>
    where
        F: FnOnce() -> Result<Arc<TableSchema>, DynamoError>,
    {
        self.dispatch(table_name, true, fetch)
    }

    fn dispatch<F>(
        &self,
        table_name: &str,
        use_cooldown: bool,
        fetch: F,
    ) -> Result<RefreshResult, DynamoError>
    where
        F: FnOnce() -> Result<Arc<TableSchema>, DynamoError>,
    {
        let plan = {
            let mut state = self.state.lock();
            let now = Instant::now();
            if let Some(cell) = state.inflight.get(table_name) {
                DispatchPlan::Wait(Arc::clone(cell))
            } else if use_cooldown && let Some(outcome) = state.get_cooldown(table_name, now) {
                DispatchPlan::CooldownHit(outcome)
            } else if state.inflight.len() >= self.max_entries {
                DispatchPlan::CapacityFull
            } else {
                let cell = Arc::new(InflightCell::new());
                let generation = state.current_generation(table_name);
                state
                    .inflight
                    .insert(table_name.to_owned(), Arc::clone(&cell));
                DispatchPlan::Leader { cell, generation }
            }
        };

        match plan {
            DispatchPlan::Wait(cell) => Ok(self.wait_for_leader(&cell)),
            DispatchPlan::CooldownHit(CooldownOutcome::Refreshed(schema)) => {
                Ok(RefreshResult::Refreshed(schema))
            }
            DispatchPlan::CooldownHit(CooldownOutcome::NotFound) => {
                Ok(RefreshResult::NotFoundCooldown)
            }
            DispatchPlan::CapacityFull => Ok(RefreshResult::Bypassed),
            DispatchPlan::Leader { cell, generation } => {
                let guard = LeaderGuard {
                    coalescer: self,
                    table_name: table_name.to_owned(),
                    cell,
                    generation,
                    populate_cooldown: use_cooldown,
                    completed: false,
                };
                let result = fetch();
                match result {
                    Ok(schema) => {
                        if guard.finish_ok(Arc::clone(&schema)) {
                            Ok(RefreshResult::Fenced)
                        } else {
                            Ok(RefreshResult::Refreshed(schema))
                        }
                    }
                    Err(err) => {
                        if guard.finish_err(&err) {
                            Ok(RefreshResult::Fenced)
                        } else {
                            Err(err)
                        }
                    }
                }
            }
        }
    }

    fn wait_for_leader(&self, cell: &InflightCell) -> RefreshResult {
        let deadline = Instant::now() + self.wait_timeout;
        let mut guard = cell.outcome.lock();
        loop {
            match &*guard {
                InflightOutcome::Pending => {
                    if Instant::now() >= deadline {
                        return RefreshResult::Bypassed;
                    }
                    let res = cell.cv.wait_until(&mut guard, deadline);
                    if res.timed_out() && matches!(*guard, InflightOutcome::Pending) {
                        return RefreshResult::Bypassed;
                    }
                }
                InflightOutcome::Refreshed(schema) => {
                    return RefreshResult::Refreshed(Arc::clone(schema));
                }
                InflightOutcome::Fenced => return RefreshResult::Fenced,
                InflightOutcome::Failed => return RefreshResult::Bypassed,
            }
        }
    }
}

/// RAII guard guaranteeing waiters are always woken and `inflight` is cleaned up on error or unwind.
struct LeaderGuard<'a> {
    coalescer: &'a SchemaRefreshCoalescer,
    table_name: String,
    cell: Arc<InflightCell>,
    generation: u64,
    populate_cooldown: bool,
    completed: bool,
}

impl LeaderGuard<'_> {
    fn finish_ok(mut self, schema: Arc<TableSchema>) -> bool {
        let fenced = {
            let mut state = self.coalescer.state.lock();
            let now = Instant::now();
            state.remove_inflight_if_same(&self.table_name, &self.cell);
            let fenced = state.current_generation(&self.table_name) != self.generation;
            if !fenced && self.populate_cooldown {
                state.insert_cooldown(
                    self.table_name.clone(),
                    CooldownOutcome::Refreshed(Arc::clone(&schema)),
                    now,
                    self.coalescer.cooldown_ttl,
                    self.coalescer.max_entries,
                );
            }
            fenced
        };
        if fenced {
            self.cell.publish(InflightOutcome::Fenced);
        } else {
            self.cell.publish(InflightOutcome::Refreshed(schema));
        }
        self.completed = true;
        fenced
    }

    fn finish_err(mut self, err: &DynamoError) -> bool {
        let fenced = {
            let mut state = self.coalescer.state.lock();
            let now = Instant::now();
            state.remove_inflight_if_same(&self.table_name, &self.cell);
            let fenced = state.current_generation(&self.table_name) != self.generation;
            if !fenced
                && self.populate_cooldown
                && err.code == DynamoErrorCode::ResourceNotFoundException
            {
                state.insert_cooldown(
                    self.table_name.clone(),
                    CooldownOutcome::NotFound,
                    now,
                    self.coalescer.cooldown_ttl,
                    self.coalescer.max_entries,
                );
            }
            fenced
        };
        if fenced {
            self.cell.publish(InflightOutcome::Fenced);
        } else {
            self.cell.publish(InflightOutcome::Failed);
        }
        self.completed = true;
        fenced
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        {
            let mut state = self.coalescer.state.lock();
            state.remove_inflight_if_same(&self.table_name, &self.cell);
        }
        self.cell.publish(InflightOutcome::Failed);
    }
}
