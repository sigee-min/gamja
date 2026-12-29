//! Public `Store` facade: construction, telemetry, admission, and snapshot-backed reads.

use std::sync::{
    Arc, Condvar, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use arc_swap::{ArcSwap, ArcSwapOption};
use model::{LockDomain, OrderedMutex};

use crate::{
    Address, Error, Result,
    block_container::RingLane,
    budget::{Budget, BudgetTelemetry, Class, Limits, Stats},
    device::{AlignedPair, Group},
};

use super::{
    Admission, CacheTelemetry, Export, Inner, JournalBackings, Kind, PaddedEpochShard, Permit,
    PhysicalRangeBatch, PublishedView, ReadState, ReadViewRegistry, ReclaimState, Scan,
    SnapshotPinPolicy, Value, cache, delta_overlay, fenced, read, reserve_working,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryTelemetry {
    pub budget: BudgetTelemetry,
    pub cache: CacheTelemetry,
}

#[derive(Clone)]
pub struct Store {
    pub(crate) _bg_owner: Option<Arc<delta_overlay::BgFlushOwner>>,
    pub(crate) inner: Arc<Inner>,
}

pub use contracts::storage_telemetry::StoreActivity as Activity;

impl Store {
    /// Raw-writer admission contention sentinels: transient `ResourceExhausted` texts that
    /// consumers (approval checkpoint workers) retry with backoff. Byte-identical wire texts.
    pub const RAW_WRITER_BUSY: &'static str = "raw writer is busy";
    /// The raw writer stayed busy past the caller's admission deadline.
    pub const RAW_WRITER_WAIT_TIMED_OUT: &'static str = "raw writer wait timed out";
    /// Too many callers are already queued for the raw writer.
    pub const RAW_WRITER_WAITER_LIMIT: &'static str = "raw writer waiter limit reached";
    /// The writer admission ticket counter wrapped.
    pub const WRITER_ADMISSION_EXHAUSTED: &'static str = "writer admission ticket exhausted";
    const RAW_WRITER_CONTENTION: [&'static str; 4] = [
        Self::RAW_WRITER_BUSY,
        Self::RAW_WRITER_WAIT_TIMED_OUT,
        Self::RAW_WRITER_WAITER_LIMIT,
        Self::WRITER_ADMISSION_EXHAUSTED,
    ];

    /// Construct a raw-writer contention error; `sentinel` is one of the `RAW_WRITER_*` /
    /// [`Self::WRITER_ADMISSION_EXHAUSTED`] texts.
    pub(crate) fn raw_writer_contention(sentinel: &'static str) -> Error {
        debug_assert!(Self::RAW_WRITER_CONTENTION.contains(&sentinel));
        Error::ResourceExhausted(sentinel.into())
    }

    /// Returns `true` when `error` is transient raw-writer admission contention.
    pub fn is_raw_writer_contention(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(message)
            if Self::RAW_WRITER_CONTENTION.contains(&message.as_ref()))
    }

    pub fn telemetry(&self) -> crate::telemetry::Counters {
        self.inner.metrics.counters()
    }

    pub fn activity(&self) -> Activity {
        let Ok(state) = self.inner.lock_admission() else {
            return Activity {
                draining: true,
                ..Activity::default()
            };
        };
        Activity {
            transactions: state.writers,
            journal_appends: state.journal_appends,
            journal_waiters: state.journal_waiters,
            read_views: self.inner.reads.views.active_views(),
            write_waiters: state.waiters,
            draining: state.draining,
        }
    }

    /// Reserve caller-managed codec/batch memory. Keep the lease alive until all buffers are freed.
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.memory_admission()?;
        self.inner.reserve(bytes, Class::General)
    }

    /// Reserve caller-managed codec/batch memory under an explicit budget [`Class`].
    pub fn reserve_memory_class(
        &self,
        bytes: usize,
        class: Class,
    ) -> Result<crate::budget::MemoryLease> {
        self.memory_admission()?;
        self.inner.budget.reserve(bytes, class)
    }

    pub fn owns_memory_lease(&self, lease: &crate::budget::MemoryLease) -> bool {
        self.inner.budget.owns(lease)
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        self.memory_admission()?;
        read::retain_value(&self.inner, bytes)
    }

    fn memory_admission(&self) -> Result<()> {
        let admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        Ok(())
    }

    pub fn new(group: Group, limits: Limits) -> Result<Self> {
        let ring_capacity = group
            .block_container()
            .ring_wal(RingLane::OverlayWal)
            .data_capacity();
        let threshold = delta_overlay::default_flush_threshold_bytes(&limits)
            .min((ring_capacity as usize / 2).max(64 * 1024));
        Self::new_with_overlay_threshold(
            group,
            limits,
            threshold,
            Arc::new(model::time::SystemClock),
        )
    }

    pub(crate) fn new_with_overlay_threshold(
        mut group: Group,
        limits: Limits,
        overlay_threshold_bytes: usize,
        decision_clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        if group.is_fenced() {
            return Err(fenced());
        }
        let id = group.id();
        let block_container = Arc::clone(group.block_container());
        let budget = Budget::new(limits)?;
        let cache = cache::Cache::new(&budget)?;
        let metadata_pair_lease = Self::try_enable_metadata_pair(&mut group, &budget)?;
        let commit_metrics = Arc::new(crate::telemetry::CommitMetrics::default());
        group.set_commit_metrics(commit_metrics.clone());
        let lock_domain = LockDomain::fresh();
        // Capacity comes before the first write this open may make, the overlay
        // flush. A full store must find its dead pages before it can recover.
        group.rebuild_pages_for_open(overlay_threshold_bytes)?;
        let delta_overlay = delta_overlay::DeltaOverlayManager::open(
            &mut group,
            budget.limits(),
            &budget,
            lock_domain,
            overlay_threshold_bytes,
        )?;
        delta_overlay.claims.publish(&group)?;
        let published = group.snapshot_reader()?;
        let cached_stats = ArcSwap::from_pointee(group.stats());
        let max_filter_bytes = crate::tree::filter::max_filter_bytes_for_limits(budget.limits());
        let initial_filter = Arc::new(crate::tree::filter::PrefixFilter::empty(max_filter_bytes));
        let read_views = Arc::new(ReadViewRegistry::default());
        let bg_owner = Arc::new(delta_overlay::BgFlushOwner::new(Arc::clone(
            &delta_overlay.bg_flush,
        )));
        let store = Self {
            _bg_owner: Some(bg_owner),
            inner: Arc::new(Inner {
                admission_policy: Default::default(),
                decision_clock,
                journal: JournalBackings {
                    segments: std::array::from_fn(|_| OnceLock::new()),
                    init_locks: std::array::from_fn(|_| parking_lot::Mutex::new(())),
                    approved_backings: OnceLock::new(),
                    node_admission: OnceLock::new(),
                },
                metrics: crate::telemetry::Metrics::with_commit(commit_metrics),
                delta_overlay,
                group: OrderedMutex::new_in(lock_domain, group),
                cached_stats,
                reads: ReadState {
                    root_swap: parking_lot::Mutex::new(()),
                    published: ArcSwapOption::from_pointee(PublishedView {
                        reader: published,
                        filter: initial_filter.clone(),
                    }),
                    filter_state: parking_lot::Mutex::new(initial_filter),
                    views: Arc::clone(&read_views),
                    epoch: std::array::from_fn(|_| PaddedEpochShard::default()),
                    pin_policy: OrderedMutex::new_in(lock_domain, SnapshotPinPolicy::default()),
                },
                budget,
                cache,
                admission: OrderedMutex::new_in(lock_domain, Admission::new(read_views)),
                reclaim: ReclaimState {
                    pending_free: OrderedMutex::new_in(
                        lock_domain,
                        super::reclaim::PendingFreeQueue::default(),
                    ),
                    pending_free_count: AtomicU64::new(0),
                    min_retired_at: AtomicU64::new(0),
                    last_pending_free_segments: AtomicU64::new(0),
                },
                logical_key_reads: model::CachePadded::new(AtomicU64::new(0)),
                read_sample_seq: model::CachePadded::new(AtomicU64::new(0)),
                changed: Condvar::new(),
                fenced: AtomicBool::new(false),
                id,
                block_container,
                _metadata_pair_lease: metadata_pair_lease,
            }),
        };
        store.verify_root_and_build_filter(max_filter_bytes)?;
        Ok(store)
    }

    fn try_enable_metadata_pair(
        group: &mut Group,
        budget: &Budget,
    ) -> Result<Option<crate::budget::Lease>> {
        // Optional optimization: leave the original mandatory working/result headroom intact.
        let mandatory = Limits::min_memory_bytes();
        let pair_bytes = AlignedPair::BYTES;
        if budget
            .limits()
            .memory_bytes
            .saturating_sub(budget.stats().used_bytes)
            >= mandatory + pair_bytes
        {
            let lease = budget.reserve(pair_bytes, Class::General)?;
            group.enable_metadata_pair();
            Ok(Some(lease))
        } else {
            Ok(None)
        }
    }

    /// Merge local bindings and new physical journal cuts into a single root publication.
    pub(crate) fn install_replica_tree(
        &self,
        local: fn(&[u8]) -> bool,
        mut cuts: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
        discard: impl Fn(&[u8]) -> bool,
        fresh: bool,
        mut incoming: impl FnMut() -> Result<Option<(Vec<u8>, Vec<u8>)>>,
    ) -> Result<()> {
        let _permit = self.admit_cow_writer()?;
        self.flush_delta_overlay_under_writer(false)?;
        let _working = reserve_working(&self.inner)?;
        let mut existing = self.snapshot()?.export(None)?;
        let mut row = existing.next_row()?;
        let mut group = self.inner.lock_group()?;
        let mut build = || -> Result<_> {
            let mut builder = crate::tree::BulkBuilder::new();
            let mut next = incoming()?;
            while row.is_some() || next.is_some() || !cuts.is_empty() {
                let remote = next.as_ref().map(|(k, _)| k.as_slice());
                if remote.is_some_and(local) {
                    return Err(Error::corruption("checkpoint contains local state"));
                }
                let old = row.as_ref().map(|r| r.key());
                let key = remote.into_iter().chain(old).min();
                if let Some(cut) = cuts.first_entry()
                    && key.is_none_or(|key| cut.key().as_slice() <= key)
                {
                    let (k, v) = cut.remove_entry();
                    builder.push(&mut *group, &k, &v)?;
                    if old == Some(k.as_slice()) {
                        row = existing.next_row()?;
                    }
                    continue;
                }
                if let Some(item) = &row
                    && remote.is_none_or(|key| item.key() <= key)
                {
                    if local(item.key()) {
                        if !discard(item.key()) {
                            builder.push(&mut *group, item.key(), item.value())?;
                        }
                    } else if fresh
                        && !matches!(&next,Some((k,v)) if item.key()==k.as_slice() && (item.value()==v || crate::kv::Database::empty_registry(k,item.value(),v)?))
                    {
                        return Err(Error::conflict("unexpected local data at bootstrap"));
                    }
                    row = existing.next_row()?;
                    continue;
                }
                let (k, v) = next
                    .take()
                    .ok_or_else(|| Error::corruption("missing checkpoint row"))?;
                builder.push(&mut *group, &k, &v)?;
                next = incoming()?;
            }
            let tree = builder.finish(&mut *group)?;
            let filter = crate::tree::filter::PrefixFilter::build_from_tree(
                &*group,
                &tree,
                crate::tree::filter::max_filter_bytes_for_limits(self.limits()),
            )?;
            Ok((tree, filter))
        };
        let (tree, filter) = match build() {
            Ok(t) => t,
            Err(err) => {
                if group.rollback_uncommitted().is_err() {
                    self.inner.fenced.store(true, Ordering::Release);
                    return Err(fenced());
                }
                return Err(err);
            }
        };
        let result = group.commit(tree.root());
        *self.inner.reads.filter_state.lock() = Arc::new(filter);
        self.inner
            .finish_online_commit(&group, result, None)
            .map(drop)
    }

    fn verify_root_and_build_filter(&self, max_filter_bytes: usize) -> Result<()> {
        let snapshot = self.snapshot()?;
        if snapshot.root().is_some() {
            let _working = reserve_working(&self.inner)?;
            let _result = self
                .inner
                .reserve(crate::tree::MAX_VALUE_BYTES + 128, Class::General)?;
            // Group validates root/witness records; Tree validates the chosen root payload.
            // Corruption is returned, never hidden by falling back to an older root slot.
            drop(snapshot.tree.get(&snapshot, &[])?);
            let built = Arc::new(crate::tree::filter::PrefixFilter::build_from_tree(
                &snapshot,
                &snapshot.tree,
                max_filter_bytes,
            )?);
            *self.inner.reads.filter_state.lock() = built.clone();
            self.inner
                .reads
                .published
                .store(Some(Arc::new(PublishedView {
                    reader: snapshot.reader.clone(),
                    filter: built,
                })));
        }
        Ok(())
    }

    pub fn limits(&self) -> &Limits {
        self.inner.budget.limits()
    }

    pub fn id(&self) -> [u8; 16] {
        self.inner.id
    }

    pub fn block_container(&self) -> &Arc<crate::block_container::BlockContainer> {
        &self.inner.block_container
    }

    pub fn generation(&self) -> Result<u64> {
        Ok(self.inner.lock_group()?.generation())
    }

    pub fn root(&self) -> Result<Option<Address>> {
        Ok(self.inner.lock_group()?.root())
    }

    pub fn stats(&self) -> Result<crate::device::Stats> {
        let stats = self.inner.lock_group()?.stats();
        self.inner.cached_stats.store(Arc::new(stats.clone()));
        Ok(stats)
    }

    pub fn probe_stats(&self) -> Result<crate::device::Stats> {
        let stats = self.inner.lock_group()?.probe_stats();
        self.inner.cached_stats.store(Arc::new(stats.clone()));
        Ok(stats)
    }

    /// Probes device stats without blocking on an in-flight writer `Transaction` holding `lock_group()`.
    pub fn nonblocking_probe_stats(&self) -> Result<crate::device::Stats> {
        if let Some(group) = self.inner.try_lock_group()? {
            let stats = group.probe_stats();
            self.inner.cached_stats.store(Arc::new(stats.clone()));
            return Ok(stats);
        }
        let mut stats = (**self.inner.cached_stats.load()).clone();
        stats.fenced |= self.is_fenced();
        Ok(stats)
    }

    pub fn budget_stats(&self) -> Stats {
        self.inner.budget.stats()
    }

    /// Snapshot of elastic memory budget and S3-FIFO page cache telemetry (never takes writer lock).
    pub fn memory_telemetry(&self) -> MemoryTelemetry {
        MemoryTelemetry {
            budget: self.inner.budget.telemetry(),
            cache: self.inner.cache.telemetry(),
        }
    }

    pub fn is_fenced(&self) -> bool {
        self.inner.fenced.load(Ordering::Acquire)
    }

    pub fn is_draining(&self) -> bool {
        self.inner.reads.views.is_draining() || self.inner.admission.is_poisoned()
    }

    pub(crate) fn admit(&self, kind: Kind) -> Result<Permit> {
        if matches!(kind, Kind::Journal) {
            return self.admit_journal();
        }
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
        match kind {
            Kind::Writer => {
                // A nonblocking writer must not take a released slot ahead of queued writers.
                let blocked = admission.writers != 0 || admission.waiters != 0;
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
            }
            Kind::Journal | Kind::Collection | Kind::View => unreachable!("separate admission"),
        }
        Ok(Permit::new(self.inner.clone(), kind))
    }

    /// Monotonic count of logical KV point lookups and materialized scan rows, including
    /// metadata and misses. Take deltas on an isolated store for deterministic read accounting.
    pub fn logical_key_reads(&self) -> u64 {
        self.inner
            .logical_key_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        self.snapshot()?.get(key)
    }

    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan(after, limit)
    }

    pub fn scan_prefix(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_prefix(prefix, after, limit)
    }

    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_reverse(before, limit)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.snapshot()?.read_bytes(address, output)
    }

    pub fn read_bytes_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        self.snapshot()?.read_bytes_batch(requests)
    }

    pub fn read_physical_ranges_batch(
        &self,
        ranges: &[(Address, u32)],
    ) -> Result<PhysicalRangeBatch> {
        self.snapshot()?.read_physical_ranges_batch(ranges)
    }

    pub fn export(&self, after: Option<&[u8]>) -> Result<Export> {
        self.snapshot()?.export(after)
    }
}
