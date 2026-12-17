//! Requested-memory accounting, system-aware elastic budget sizing, and pressure reclaim.
//! Includes leased results and cache pages still pinned after eviction.
//! These counters are not an allocator or a process RSS limit.

mod escrow;
mod reclaim;
mod replacement;
mod scoped;

pub use scoped::with_shared_budget;

use parking_lot::Mutex;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use model::CachePadded;
pub use model::sys_mem::SystemMemory;

use crate::{Error, PAGE_BYTES, Result};

pub(crate) use reclaim::Reclaimer;
pub(crate) use replacement::ReplacementLease;

/// Minimum automatic memory budget floor (20 MiB) unless a container cgroup enforces less.
pub const MIN_AUTO_MEMORY_BYTES: usize = 20 * 1024 * 1024;

/// Default automatic soft ceiling (2 GiB) for uncapped bare-metal / VM hosts.
pub const MAX_AUTO_HOST_MEMORY_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Byte ceiling for appended pages in replicated CoW projection and the upper
/// clamp for node-local write budgets. Lowering it changes the approval contract.
pub const MAX_WRITE_BYTES: usize = 64 * 1024 * 1024;

pub(crate) const VIEW_BYTES: usize = 16 * 1024;
pub(crate) const BACKEND_WORKING_BYTES: usize = 16 * 1024;
const DEFAULT_MEMORY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub memory_bytes: usize,
    pub cache_bytes: usize,
    pub max_read_views: usize,
    pub max_write_waiters: usize,
    pub max_write_operations: usize,
    pub max_write_bytes: usize,
    pub max_result_bytes: usize,
    pub max_transfer_bytes: usize,
}

#[forbid(unsafe_code)]
impl Default for Limits {
    fn default() -> Self {
        Self::scaled_limits(DEFAULT_MEMORY_BYTES)
    }
}

#[forbid(unsafe_code)]
impl Limits {
    /// Minimum valid `memory_bytes` required by a raw transaction `Store`.
    pub const fn min_memory_bytes() -> usize {
        crate::tree::WORKING_BYTES
            + VIEW_BYTES
            + BACKEND_WORKING_BYTES
            + crate::tree::MAX_VALUE_BYTES
            + 128
    }

    fn scaled_limits(memory_bytes: usize) -> Self {
        let align_page = |bytes: usize| bytes - (bytes % PAGE_BYTES);

        // Allocate ~60% to the elastic S3-FIFO page cache (aligned to 4 KiB pages).
        let cache_bytes = align_page(((memory_bytes as u128 * 60) / 100) as usize);

        // Scale result ceiling (~50% of budget, clamped to [MAX_VALUE_BYTES + 128, 256 MiB]).
        let min_result = crate::tree::MAX_VALUE_BYTES + 128;
        let max_result_bytes = align_page(memory_bytes / 2)
            .clamp(min_result, 256 * 1024 * 1024)
            .min(memory_bytes);

        // Scale write batch bytes (~12.5% of budget, clamped to [1 MiB, 64 MiB]; 4 MiB at 32 MiB).
        let max_write_bytes = align_page(memory_bytes / 8).clamp(1024 * 1024, MAX_WRITE_BYTES);

        // Scale transfer ceiling (~3.125% of budget, clamped to [256 KiB, 16 MiB]; 1 MiB at 32 MiB).
        let max_transfer_bytes = align_page(memory_bytes / 32).clamp(256 * 1024, 16 * 1024 * 1024);

        // Scale concurrency/operation bounds within `validate()` ceilings (16 / 16 / 512 at 32 MiB).
        let max_read_views = (memory_bytes / (2 * 1024 * 1024)).clamp(4, 1024);
        let max_write_waiters = (memory_bytes / (2 * 1024 * 1024)).clamp(4, 1024);
        let max_write_operations = (memory_bytes / (64 * 1024)).clamp(128, 8192);

        Self {
            memory_bytes,
            cache_bytes,
            max_read_views,
            max_write_waiters,
            max_write_operations,
            max_write_bytes,
            max_result_bytes,
            max_transfer_bytes,
        }
    }

    /// Derive proportionally scaled, validated `Limits` for any total `memory_bytes`
    /// at or above `Self::min_memory_bytes()`.
    pub fn for_memory_budget(memory_bytes: usize) -> Result<Self> {
        if memory_bytes < Self::min_memory_bytes() {
            return Err(Error::InvalidArgument(
                "memory budget below minimum raw transaction requirement".into(),
            ));
        }
        let limits = Self::scaled_limits(memory_bytes);
        limits.validate()?;
        Ok(limits)
    }

    /// Compute the automatic `Limits::memory_bytes` budget from detected system memory:
    /// - Cgroup-constrained container: 65% of effective limit (`O_DIRECT` avoids hidden OS page cache).
    /// - Uncapped host: 25% of available/physical RAM, soft-capped at 2 GiB.
    /// - Floored at `MIN_AUTO_MEMORY_BYTES` (20 MiB), unless the effective limit itself is
    ///   smaller than 20 MiB, in which case it clamps down safely to `Limits::min_memory_bytes()`.
    pub fn auto_budget_bytes(memory: SystemMemory) -> usize {
        let min_valid = Self::min_memory_bytes() as u64;
        let min_auto = MIN_AUTO_MEMORY_BYTES as u64;
        let max_host = MAX_AUTO_HOST_MEMORY_BYTES as u64;

        let raw = match (memory.cgroup_limit_bytes, memory.host_available_bytes) {
            (Some(cg), host) => {
                let effective = host.map_or(cg, |h| cg.min(h));
                let scaled = (u128::from(effective) * 65 / 100) as u64;
                if effective >= min_auto {
                    scaled.max(min_auto).min(effective)
                } else {
                    scaled.max(min_valid)
                }
            }
            (None, Some(host)) => {
                let scaled = (host / 4).min(max_host);
                if host >= min_auto {
                    scaled.max(min_auto)
                } else {
                    scaled.max(min_valid)
                }
            }
            (None, None) => min_auto,
        };

        let clamped = usize::try_from(raw).unwrap_or(usize::MAX);
        let aligned = clamped - (clamped % PAGE_BYTES);
        aligned.max(Self::min_memory_bytes())
    }

    /// Probe the current system's container cgroup and host memory bounds via [`model::sys_mem::detect`].
    pub fn detect_system_memory() -> SystemMemory {
        model::sys_mem::detect()
    }

    /// Derive validated `Limits` from an explicit `SystemMemory` snapshot.
    pub fn from_system_memory(memory: SystemMemory) -> Self {
        let budget = Self::auto_budget_bytes(memory).max(Self::min_memory_bytes());
        Self::scaled_limits(budget)
    }

    /// Automatically size `Limits` for the current container or host memory environment.
    pub fn from_system() -> Self {
        Self::from_system_memory(Self::detect_system_memory())
    }

    pub fn write_limit(&self) -> WriteCost {
        WriteCost {
            operations: self.max_write_operations,
            bytes: self.max_write_bytes,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.memory_bytes < Self::min_memory_bytes()
            || self.cache_bytes > self.memory_bytes
            || self.max_read_views == 0
            || self.max_read_views > 1024
            || self.max_write_waiters > 1024
            || self.max_write_operations == 0
            || self.max_write_bytes == 0
            || self.max_result_bytes == 0
            || self.max_result_bytes > self.memory_bytes
            || self.max_transfer_bytes == 0
        {
            return Err(Error::InvalidArgument(
                "invalid raw transaction memory or batch limits".into(),
            ));
        }
        Ok(())
    }
}

/// Logical operations and bytes charged by a raw write transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteCost {
    pub operations: usize,
    pub bytes: usize,
}

#[forbid(unsafe_code)]
impl WriteCost {
    pub fn fits(self, limit: Self) -> bool {
        self.operations <= limit.operations && self.bytes <= limit.bytes
    }

    pub(crate) fn check(self, limit: Self) -> Result<()> {
        if self.operations > limit.operations {
            return Err(Error::ResourceExhausted(
                "raw write batch exceeds operation limit".into(),
            ));
        }
        if self.bytes > limit.bytes {
            return Err(Error::ResourceExhausted(
                "raw write batch exceeds byte limit".into(),
            ));
        }
        Ok(())
    }
}

#[forbid(unsafe_code)]
impl std::ops::Add for WriteCost {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            operations: self.operations.saturating_add(other.operations),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub used_bytes: usize,
    pub peak_bytes: usize,
    pub cache_bytes: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetTelemetry {
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub peak_bytes: u64,
    pub cache_bytes: u64,
    pub elastic_reclaims_total: u64,
    pub elastic_reclaimed_bytes_total: u64,
    pub memory_denials_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    General,
    Cache,
    Control,
}

/// Maps the active thread's `model::io::Class` to the storage memory budget class.
#[inline]
pub(crate) fn io_budget_class() -> Class {
    if model::io::current() == model::io::Class::Control {
        Class::Control
    } else {
        Class::General
    }
}

#[derive(Clone)]
pub struct MemoryBudget {
    pub(super) state: Arc<State>,
}

pub(crate) type Budget = MemoryBudget;

pub(super) struct State {
    pub(super) limits: Limits,
    pub(super) escrow_enabled: bool,
    pub(super) escrow_chunk_bytes: usize,
    pub(super) control_headroom_bytes: usize,
    pub(super) used_bytes: CachePadded<AtomicUsize>,
    pub(super) cache_bytes: CachePadded<AtomicUsize>,
    pub(super) control_bytes: CachePadded<AtomicUsize>,
    pub(super) peak_bytes: CachePadded<AtomicUsize>,
    pub(super) escrow_slots: [CachePadded<AtomicUsize>; escrow::ESCROW_SHARDS],
    pub(super) reclaim_lock: Mutex<()>,
    pub(super) reclaimers: Mutex<Vec<Weak<dyn Reclaimer>>>,
    pub(super) elastic_reclaims_total: CachePadded<AtomicU64>,
    pub(super) elastic_reclaimed_bytes_total: CachePadded<AtomicU64>,
    pub(super) memory_denials_total: CachePadded<AtomicU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReserveReject {
    Overflow,
    CacheFull,
    MemoryFull,
}

#[forbid(unsafe_code)]
impl State {
    #[inline]
    fn record_peak(&self, total: usize) {
        if total > self.peak_bytes.load(Ordering::Relaxed) {
            self.peak_bytes.fetch_max(total, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn release_global_bytes(&self, bytes: usize, class: Class) {
        if class == Class::Control {
            let prev_ctrl = self.control_bytes.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(prev_ctrl >= bytes, "control_bytes underflow");
            return;
        }
        let prev_used = self.used_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(prev_used >= bytes, "used_bytes underflow");
        if class == Class::Cache {
            let prev_cache = self.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(prev_cache >= bytes, "cache_bytes underflow");
        }
    }

    fn try_reserve_cache_counter(&self, bytes: usize) -> bool {
        let mut current_cache = self.cache_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next_cache) = current_cache.checked_add(bytes) else {
                return false;
            };
            if next_cache > self.limits.cache_bytes {
                return false;
            }
            match self.cache_bytes.compare_exchange_weak(
                current_cache,
                next_cache,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current_cache = observed,
            }
        }
    }

    pub(super) fn try_reserve_global_bytes(
        &self,
        bytes: usize,
        class: Class,
    ) -> std::result::Result<(), ReserveReject> {
        if class == Class::Control {
            let mut cur = self.control_bytes.load(Ordering::Relaxed);
            loop {
                match cur.checked_add(bytes) {
                    Some(total) if total <= self.control_headroom_bytes => {
                        match self.control_bytes.compare_exchange_weak(
                            cur,
                            total,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => return Ok(()),
                            Err(observed) => cur = observed,
                        }
                    }
                    Some(_) => return Err(ReserveReject::MemoryFull),
                    None => return Err(ReserveReject::Overflow),
                }
            }
        }
        if class == Class::Cache && !self.try_reserve_cache_counter(bytes) {
            return Err(ReserveReject::CacheFull);
        }

        let mut current_used = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let reject = match current_used.checked_add(bytes) {
                Some(total) if total <= self.limits.memory_bytes => {
                    match self.used_bytes.compare_exchange_weak(
                        current_used,
                        total,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            self.record_peak(total);
                            return Ok(());
                        }
                        Err(observed) => {
                            current_used = observed;
                            continue;
                        }
                    }
                }
                Some(_) => ReserveReject::MemoryFull,
                None => ReserveReject::Overflow,
            };
            if class == Class::Cache {
                let prev = self.cache_bytes.fetch_sub(bytes, Ordering::AcqRel);
                debug_assert!(prev >= bytes, "cache_bytes underflow on rollback");
            }
            return Err(reject);
        }
    }
}

#[forbid(unsafe_code)]
impl MemoryBudget {
    pub fn owns(&self, lease: &MemoryLease) -> bool {
        Arc::ptr_eq(&self.state, &lease.state)
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    pub fn new(limits: Limits) -> Result<Self> {
        limits.validate()?;
        if let Some(shared) = scoped::try_clone_scoped_budget(&limits)? {
            return Ok(shared);
        }
        let escrow_enabled = limits.memory_bytes >= escrow::MIN_ESCROW_MEMORY_BYTES;
        let escrow_chunk_bytes = escrow::escrow_chunk_bytes(limits.memory_bytes);
        let control_headroom_bytes = limits.memory_bytes.max(32 * 1024 * 1024);
        Ok(Self {
            state: Arc::new(State {
                limits,
                escrow_enabled,
                escrow_chunk_bytes,
                control_headroom_bytes,
                used_bytes: CachePadded::new(AtomicUsize::new(0)),
                cache_bytes: CachePadded::new(AtomicUsize::new(0)),
                control_bytes: CachePadded::new(AtomicUsize::new(0)),
                peak_bytes: CachePadded::new(AtomicUsize::new(0)),
                escrow_slots: escrow::new_escrow_slots(),
                reclaim_lock: Mutex::new(()),
                reclaimers: Mutex::new(Vec::new()),
                elastic_reclaims_total: CachePadded::new(AtomicU64::new(0)),
                elastic_reclaimed_bytes_total: CachePadded::new(AtomicU64::new(0)),
                memory_denials_total: CachePadded::new(AtomicU64::new(0)),
            }),
        })
    }

    pub fn limits(&self) -> &Limits {
        &self.state.limits
    }

    pub fn stats(&self) -> Stats {
        let (global_used, idle_escrow) = self.state.snapshot_used_and_escrow();
        let used_bytes = global_used.saturating_sub(idle_escrow);
        let cache_bytes = self
            .state
            .cache_bytes
            .load(Ordering::Acquire)
            .min(used_bytes);
        let peak_bytes = self
            .state
            .peak_bytes
            .load(Ordering::Acquire)
            .max(used_bytes);
        Stats {
            used_bytes,
            peak_bytes,
            cache_bytes,
        }
    }

    pub fn telemetry(&self) -> BudgetTelemetry {
        let stats = self.stats();
        BudgetTelemetry {
            budget_bytes: self.state.limits.memory_bytes as u64,
            used_bytes: stats.used_bytes as u64,
            peak_bytes: stats.peak_bytes as u64,
            cache_bytes: stats.cache_bytes as u64,
            elastic_reclaims_total: self.state.elastic_reclaims_total.load(Ordering::Relaxed),
            elastic_reclaimed_bytes_total: self
                .state
                .elastic_reclaimed_bytes_total
                .load(Ordering::Relaxed),
            memory_denials_total: self.state.memory_denials_total.load(Ordering::Relaxed),
        }
    }

    pub fn reserve(&self, bytes: usize, class: Class) -> Result<Lease> {
        Self::reserve_in_state(&self.state, bytes, class)
    }

    fn reserve_in_state(state: &Arc<State>, bytes: usize, class: Class) -> Result<Lease> {
        if bytes == 0 || (state.escrow_eligible(bytes, class) && state.try_reserve_escrow(bytes)) {
            return Ok(Lease {
                state: state.clone(),
                bytes,
                class,
            });
        }
        match state.try_reserve_global_bytes(bytes, class) {
            Ok(()) => Ok(Lease {
                state: state.clone(),
                bytes,
                class,
            }),
            Err(reject) => match class {
                Class::Cache => {
                    if reject == ReserveReject::MemoryFull
                        && state.drain_escrow_all() > 0
                        && state.try_reserve_global_bytes(bytes, class).is_ok()
                    {
                        return Ok(Lease {
                            state: state.clone(),
                            bytes,
                            class,
                        });
                    }
                    Err(exhausted())
                }
                Class::General => match reject {
                    ReserveReject::Overflow => {
                        Self::record_denial_in_state(state, bytes, 0);
                        Err(exhausted())
                    }
                    ReserveReject::MemoryFull | ReserveReject::CacheFull => {
                        Self::reserve_slow_general_in_state(state, bytes)
                    }
                },
                Class::Control => Err(exhausted()),
            },
        }
    }
}

#[must_use = "dropping a MemoryLease immediately releases the reserved memory budget"]
pub struct MemoryLease {
    pub(super) state: Arc<State>,
    pub(super) bytes: usize,
    pub(super) class: Class,
}
pub(crate) type Lease = MemoryLease;

#[forbid(unsafe_code)]
impl MemoryLease {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn resize(&mut self, new_bytes: usize) -> Result<()> {
        if new_bytes > self.bytes {
            let extra = Budget::reserve_in_state(&self.state, new_bytes - self.bytes, self.class)?;
            self.merge(extra);
        } else {
            let difference = self.bytes - new_bytes;
            self.release_bytes(difference);
            self.bytes = new_bytes;
        }
        Ok(())
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        assert!(
            Arc::ptr_eq(&self.state, &other.state) && self.class == other.class,
            "leases belong to different budgets"
        );
        self.bytes += other.bytes;
        other.bytes = 0;
    }

    /// Transfer `bytes` out of `self` into a new independent `MemoryLease` without
    /// mutating budget counters (total leased bytes remain strictly invariant).
    pub(crate) fn split(&mut self, bytes: usize) -> Self {
        assert!(
            bytes <= self.bytes,
            "cannot split {bytes} bytes from a {}-byte lease",
            self.bytes
        );
        self.bytes -= bytes;
        Self {
            state: Arc::clone(&self.state),
            bytes,
            class: self.class,
        }
    }

    fn release_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if self.state.escrow_eligible(bytes, self.class) && self.state.try_return_to_escrow(bytes) {
            return;
        }
        self.state.release_global_bytes(bytes, self.class);
    }
}

#[forbid(unsafe_code)]
impl Drop for MemoryLease {
    fn drop(&mut self) {
        self.release_bytes(self.bytes);
    }
}

#[forbid(unsafe_code)]
pub(crate) fn exhausted() -> Error {
    Error::ResourceExhausted("raw store memory budget exhausted".into())
}
