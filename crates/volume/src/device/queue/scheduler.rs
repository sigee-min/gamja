//! Fair per-backing-device I/O submission scheduler, counters, and limits.

mod configuration;

#[cfg(target_os = "linux")]
use super::trace::journal_thread_cpu_ns;
use super::trace::{
    JournalPhase, JournalTrace, current_journal_trace, journal_guest_clock_ns,
    journal_phase_probe_enabled, journal_phase_slow_ns, record_request_device,
};
use crate::{Error, Result};
use model::io::{self as owner, Class};
use parking_lot::{Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    fs::File,
    io,
    sync::{Arc, OnceLock, Weak},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IoDomain {
    /// Linux physical block identity after resolving aliases such as partitions.
    LinuxBlock { major: u32, minor: u32 },
    /// OS device number when a physical block identity cannot be resolved.
    /// Files and directories use their filesystem device number, and block devices use
    /// their own device number. This identity is local to the running system.
    DeviceId(u64),
    /// Handles without a usable device number share this domain.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum IoOp {
    Read,
    Write,
    Flush,
    DurableWrite,
}

impl IoOp {
    pub const ALL: [Self; 4] = [Self::Read, Self::Write, Self::Flush, Self::DurableWrite];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Flush => "flush",
            Self::DurableWrite => "durable_write",
        }
    }

    pub(super) fn flush(self) -> bool {
        matches!(self, Self::Flush | Self::DurableWrite)
    }
}

pub(super) const FILES_FLUSH: usize = Class::ALL.len() * IoOp::ALL.len();
const LANES: usize = FILES_FLUSH + 1;

#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceIoCounters {
    pub operations: u64,
    pub failures: u64,
    pub requested_bytes: u64,
    pub completed_bytes: u64,
    pub waited: u64,
    pub wakeups: u64,
    pub reparks: u64,
    pub blocked_by_durable: u64,
    pub wait_ns: u64,
    pub max_wait_ns: u64,
    pub service_ns: u64,
}

impl DeviceIoCounters {
    fn merge(&mut self, sample: Self) {
        self.operations = self.operations.saturating_add(sample.operations);
        self.failures = self.failures.saturating_add(sample.failures);
        self.requested_bytes = self.requested_bytes.saturating_add(sample.requested_bytes);
        self.completed_bytes = self.completed_bytes.saturating_add(sample.completed_bytes);
        self.waited = self.waited.saturating_add(sample.waited);
        self.wakeups = self.wakeups.saturating_add(sample.wakeups);
        self.reparks = self.reparks.saturating_add(sample.reparks);
        self.blocked_by_durable = self
            .blocked_by_durable
            .saturating_add(sample.blocked_by_durable);
        self.wait_ns = self.wait_ns.saturating_add(sample.wait_ns);
        self.max_wait_ns = self.max_wait_ns.max(sample.max_wait_ns);
        self.service_ns = self.service_ns.saturating_add(sample.service_ns);
    }
}

#[derive(Clone, Debug)]
pub struct DeviceIoStats {
    pub domain: IoDomain,
    pub max_inflight: usize,
    pub max_transfer_bytes: usize,
    pub max_inflight_bytes: usize,
    pub inflight: usize,
    pub inflight_bytes: usize,
    pub waiters: usize,
    pub peak_inflight: usize,
    pub peak_inflight_bytes: usize,
    pub peak_waiters: usize,
    pub durable_busy_ns: u64,
    pub by_class: [DeviceIoCounters; Class::ALL.len()],
    pub by_op: [DeviceIoCounters; IoOp::ALL.len()],
    lanes: [[DeviceIoCounters; IoOp::ALL.len()]; Class::ALL.len()],
}

impl DeviceIoStats {
    pub fn lane(&self, class: Class, op: IoOp) -> DeviceIoCounters {
        self.lanes[class as usize][op as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IoLimits {
    depth: usize,
    pub(super) transfer: usize,
    bytes: usize,
}

impl IoLimits {
    pub(super) fn new(depth: usize, transfer: usize) -> Result<Self> {
        if depth == 0 || transfer == 0 {
            return Err(Error::InvalidArgument("invalid device queue limits".into()));
        }
        // Preserve complete positional metadata-page transfers even when the
        // application-level body limit is smaller than a metadata page.
        let transfer = transfer.max(crate::PAGE_BYTES) / crate::PAGE_BYTES * crate::PAGE_BYTES;
        let bytes = depth.checked_mul(transfer).ok_or(Error::InvalidArgument(
            "device queue byte budget overflow".into(),
        ))?;
        Ok(Self {
            depth,
            transfer,
            bytes,
        })
    }
}

#[derive(Default)]
pub(super) struct State {
    inflight: usize,
    bytes: usize,
    backgrounds: usize,
    flushes: usize,
    pub(super) waiting: [VecDeque<Arc<Condvar>>; LANES],
    waiters: usize,
    pub(super) next: usize,
    pub(super) files_flush_yielded: bool,
    peak_inflight: usize,
    peak_bytes: usize,
    peak_waiters: usize,
    durable_busy_since: Option<Instant>,
    durable_busy_ns: u64,
    lanes: [[DeviceIoCounters; IoOp::ALL.len()]; Class::ALL.len()],
}

impl State {
    fn can_start(&self, class: Class, op: IoOp, limits: IoLimits) -> bool {
        self.inflight < limits.depth
            && (!op.flush() || self.flushes == 0)
            && (class != Class::Background
                || self.backgrounds < limits.depth.saturating_sub(1).max(1))
    }

    pub(super) fn turn(&self, limits: IoLimits) -> Option<usize> {
        let files_ready = !self.waiting[FILES_FLUSH].is_empty()
            && self.can_start(Class::Control, IoOp::Flush, limits);
        if files_ready && self.files_flush_yielded {
            return Some(FILES_FLUSH);
        }
        let eligible = || {
            (0..LANES)
                .map(|step| (self.next + step) % LANES)
                .filter(|&lane| {
                    if lane == FILES_FLUSH {
                        return files_ready;
                    }
                    !self.waiting[lane].is_empty()
                        && self.can_start(
                            Class::ALL[lane / IoOp::ALL.len()],
                            IoOp::ALL[lane % IoOp::ALL.len()],
                            limits,
                        )
                })
        };
        match eligible().next()? {
            FILES_FLUSH => eligible()
                .find(|&lane| foreground_durable(lane))
                .or(Some(FILES_FLUSH)),
            lane => Some(lane),
        }
    }

    pub(super) fn advance(&mut self, lane: usize) {
        self.next = (lane + 1) % LANES;
        if lane == FILES_FLUSH {
            self.files_flush_yielded = false;
        } else if !self.waiting[FILES_FLUSH].is_empty() && foreground_durable(lane) {
            self.files_flush_yielded = true;
        }
    }

    fn wake_next(&self, limits: IoLimits) {
        if self.waiters != 0
            && self.inflight < limits.depth
            && let Some(lane) = self.turn(limits)
        {
            self.waiting[lane][0].notify_one();
        }
    }
}

fn foreground_durable(lane: usize) -> bool {
    lane < FILES_FLUSH
        && matches!(
            Class::ALL[lane / IoOp::ALL.len()],
            Class::Block | Class::S3 | Class::Nfs
        )
        && IoOp::ALL[lane % IoOp::ALL.len()].flush()
}

pub(crate) struct DeviceQueue {
    domain: IoDomain,
    limits: OnceLock<IoLimits>,
    state: Mutex<State>,
    #[cfg(target_os = "linux")]
    staging_bytes: AtomicUsize,
    #[cfg(target_os = "linux")]
    peak_staging_bytes: AtomicUsize,
}

#[cfg(target_os = "linux")]
pub(crate) struct StagingReservation<'a> {
    queue: &'a DeviceQueue,
    bytes: usize,
}

#[cfg(target_os = "linux")]
impl Drop for StagingReservation<'_> {
    fn drop(&mut self) {
        self.queue
            .staging_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Registry mapping backing-device [`IoDomain`]s to shared [`DeviceQueue`] instances.
///
/// Production code uses the process-global default registry automatically; tests can
/// construct an isolated registry with [`DeviceQueueRegistry::new`] and bind it to the
/// current thread via [`DeviceQueueRegistry::scope`] so sibling tests on the same
/// filesystem never share queue limits or inflight counters.
#[derive(Clone, Default)]
pub struct DeviceQueueRegistry {
    domains: Arc<Mutex<HashMap<IoDomain, Weak<DeviceQueue>>>>,
}

impl DeviceQueueRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute `work` with `self` installed as the active [`DeviceQueue`] registry for
    /// handles opened on the current thread, restoring the previous registry on return or unwind.
    pub fn scope<T>(&self, work: impl FnOnce() -> T) -> T {
        struct Restore(Option<DeviceQueueRegistry>);
        impl Drop for Restore {
            fn drop(&mut self) {
                SCOPED_REGISTRY.with(|cell| {
                    *cell.borrow_mut() = self.0.take();
                });
            }
        }
        let previous = SCOPED_REGISTRY.with(|cell| cell.borrow_mut().replace(self.clone()));
        let _restore = Restore(previous);
        work()
    }

    pub(super) fn for_domain(&self, domain: IoDomain) -> Arc<DeviceQueue> {
        let mut domains = self.domains.lock();
        if let Some(queue) = domains.get(&domain).and_then(Weak::upgrade) {
            return queue;
        }
        domains.retain(|_, queue| queue.strong_count() != 0);
        let queue = Arc::new(DeviceQueue::new(domain));
        domains.insert(domain, Arc::downgrade(&queue));
        queue
    }
}

static DOMAINS: OnceLock<DeviceQueueRegistry> = OnceLock::new();

thread_local! {
    static SCOPED_REGISTRY: RefCell<Option<DeviceQueueRegistry>> = const { RefCell::new(None) };
}

impl DeviceQueue {
    fn new(domain: IoDomain) -> Self {
        Self {
            domain,
            limits: OnceLock::new(),
            state: Mutex::default(),
            #[cfg(target_os = "linux")]
            staging_bytes: AtomicUsize::new(0),
            #[cfg(target_os = "linux")]
            peak_staging_bytes: AtomicUsize::new(0),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn reserve_staging(&self, bytes: usize) -> StagingReservation<'_> {
        let active = self.staging_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
        self.peak_staging_bytes.fetch_max(active, Ordering::AcqRel);
        if let Some(limits) = self.limits.get() {
            debug_assert!(
                active <= limits.bytes,
                "staging {active} > {}",
                limits.bytes
            );
        }
        StagingReservation { queue: self, bytes }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn domain(&self) -> IoDomain {
        self.domain
    }

    pub(super) fn limits(&self) -> Option<IoLimits> {
        self.limits.get().copied()
    }

    pub(super) fn for_domain(domain: IoDomain) -> Arc<Self> {
        if let Some(registry) = SCOPED_REGISTRY.with(|cell| cell.borrow().clone()) {
            return registry.for_domain(domain);
        }
        DOMAINS
            .get_or_init(DeviceQueueRegistry::new)
            .for_domain(domain)
    }

    pub(super) fn run(
        &self,
        op: IoOp,
        bytes: usize,
        file: Option<&File>,
        io: impl FnOnce() -> io::Result<usize>,
    ) -> io::Result<usize> {
        let Some(limits) = self.limits.get() else {
            if owner::trace::enabled()
                && let Some(trace) = owner::trace::current()
            {
                let start = Instant::now();
                let result = io();
                record_request_device(&trace, op, Duration::ZERO, start.elapsed());
                return result;
            }
            return io();
        };
        // A caller must split a transfer before admission, including vectored writes.
        if bytes > limits.transfer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "device transfer exceeds queue cap",
            ));
        }
        let class = owner::current();
        let lane = if class == Class::Control
            && op == IoOp::Flush
            && current_journal_trace().is_some_and(|trace| {
                matches!(trace.phase, JournalPhase::FilesCheckpoint)
                    && matches!(
                        trace.commit_stage,
                        Some(crate::telemetry::Stage::PayloadFlush)
                    )
            }) {
            FILES_FLUSH
        } else {
            class as usize * IoOp::ALL.len() + op as usize
        };
        let since = Instant::now();
        let journal_trace = journal_phase_probe_enabled()
            .then(|| {
                current_journal_trace().or_else(|| {
                    let phase = if op.flush() {
                        JournalPhase::Durable
                    } else if class == Class::Nfs && op == IoOp::Read {
                        JournalPhase::NfsRead
                    } else {
                        return None;
                    };
                    Some(JournalTrace {
                        phase,
                        commit_stage: None,
                    })
                })
            })
            .flatten()
            .map(|trace| (trace, owner::trace::monotonic_ns()));
        let mut state = self.state.lock();
        let blocked_by_durable = op.flush() && state.flushes != 0;
        let mut wakeups: u64 = 0;
        if state.waiters != 0 || !state.can_start(class, op, *limits) {
            let ready = Arc::new(Condvar::new());
            state.waiting[lane].push_back(Arc::clone(&ready));
            state.waiters += 1;
            // Keep queue position, eligibility and parking under the same lock.
            while !Arc::ptr_eq(&state.waiting[lane][0], &ready) || state.turn(*limits) != Some(lane)
            {
                state.peak_waiters = state.peak_waiters.max(state.waiters);
                // A newly queued Files flush can change which foreground lane gets the turn.
                state.wake_next(*limits);
                ready.wait(&mut state);
                wakeups = wakeups.saturating_add(1);
            }
            state.waiting[lane].pop_front();
            state.waiters -= 1;
        }
        state.advance(lane);
        state.inflight += 1;
        state.bytes += bytes;
        state.backgrounds += usize::from(class == Class::Background);
        state.flushes += usize::from(op.flush());
        state.peak_inflight = state.peak_inflight.max(state.inflight);
        state.peak_bytes = state.peak_bytes.max(state.bytes);
        debug_assert!(state.bytes <= limits.bytes);
        state.wake_next(*limits);
        let started = Instant::now();
        if op.flush() && state.flushes == 1 {
            state.durable_busy_since = Some(started);
        }
        let granted_ns = journal_trace.map(|_| owner::trace::monotonic_ns());
        drop(state);
        let mut permit = Submit {
            queue: self,
            limits,
            class,
            op,
            bytes,
            wakeups,
            blocked_by_durable,
            wait: started.duration_since(since),
            started,
            completed: None,
        };
        let guest_start_ns = journal_trace.map(|_| journal_guest_clock_ns()).unwrap_or(0);
        #[cfg(target_os = "linux")]
        let cpu_start = journal_trace
            .filter(|_| op.flush())
            .map(|_| journal_thread_cpu_ns());
        let result = io();
        #[cfg(target_os = "linux")]
        let cpu_end = cpu_start.map(|start| journal_thread_cpu_ns().saturating_sub(start));
        permit.completed = result.as_ref().ok().copied();
        if let Some(((trace, ready_ns), granted_ns)) = journal_trace.zip(granted_ns) {
            let guest_end_ns = journal_guest_clock_ns();
            let done_ns = owner::trace::monotonic_ns();
            drop(permit);
            if done_ns - ready_ns < journal_phase_slow_ns() {
                return result;
            }
            let request = owner::trace::current().map_or(0, |trace| trace.id());
            let domain = match self.domain {
                IoDomain::LinuxBlock { major, minor } => {
                    (u64::from(major) << 32) | u64::from(minor)
                }
                IoDomain::DeviceId(_) | IoDomain::Unknown => u64::MAX,
            };
            let completed_bytes = result.as_ref().copied().unwrap_or(0);
            let commit_stage = trace.commit_stage;
            use std::os::unix::fs::MetadataExt;
            let (dev, inode) = file
                .and_then(|file| file.metadata().ok())
                .map_or((0, 0), |metadata| (metadata.dev(), metadata.ino()));
            #[cfg(target_os = "linux")]
            let tid: i32 = rustix::thread::gettid().as_raw_pid();
            #[cfg(not(target_os = "linux"))]
            let tid: i32 = 0;
            #[cfg(target_os = "linux")]
            let thread_cpu_ns = cpu_end.unwrap_or(0);
            #[cfg(not(target_os = "linux"))]
            let thread_cpu_ns: u64 = 0;
            model::log::info(
                "journal_durable_phase",
                "recorded",
                &[
                    model::log::Field::u64("pid", u64::from(std::process::id())),
                    model::log::Field::str("class", class.name()),
                    model::log::Field::str("phase", trace.phase.name()),
                    model::log::Field::str("op", op.name()),
                    model::log::Field::u64("domain", domain),
                    model::log::Field::u64("dev", dev),
                    model::log::Field::u64("inode", inode),
                    model::log::Field::u64("ready_ns", ready_ns),
                    model::log::Field::u64("granted_ns", granted_ns),
                    model::log::Field::u64("done_ns", done_ns),
                    model::log::Field::u64("guest_start_ns", guest_start_ns),
                    model::log::Field::u64("guest_end_ns", guest_end_ns),
                    model::log::Field::i64("tid", i64::from(tid)),
                    model::log::Field::u64("thread_cpu_ns", thread_cpu_ns),
                    model::log::Field::u64("request", request),
                    model::log::Field::usize("bytes", bytes),
                    model::log::Field::usize("completed_bytes", completed_bytes),
                    model::log::Field::debug("commit_stage", &commit_stage),
                    model::log::Field::u64("ok", u64::from(result.is_ok())),
                ],
            );
        }
        result
    }

    pub(super) fn stats(&self) -> Option<DeviceIoStats> {
        let limits = self.limits.get()?;
        let state = self.state.lock();
        let mut snapshot = DeviceIoStats {
            domain: self.domain,
            max_inflight: limits.depth,
            max_transfer_bytes: limits.transfer,
            max_inflight_bytes: limits.bytes,
            inflight: state.inflight,
            inflight_bytes: state.bytes,
            waiters: state.waiters,
            peak_inflight: state.peak_inflight,
            peak_inflight_bytes: state.peak_bytes,
            peak_waiters: state.peak_waiters,
            durable_busy_ns: state.durable_busy_ns.saturating_add(
                state
                    .durable_busy_since
                    .map_or(0, |start| nanos(start.elapsed())),
            ),
            by_class: Default::default(),
            by_op: Default::default(),
            lanes: state.lanes,
        };
        drop(state);
        for (class, lanes) in snapshot.lanes.iter().enumerate() {
            for (op, &sample) in lanes.iter().enumerate() {
                snapshot.by_class[class].merge(sample);
                snapshot.by_op[op].merge(sample);
            }
        }
        Some(snapshot)
    }
}

struct Submit<'a> {
    queue: &'a DeviceQueue,
    limits: &'a IoLimits,
    class: Class,
    op: IoOp,
    bytes: usize,
    wakeups: u64,
    blocked_by_durable: bool,
    wait: Duration,
    started: Instant,
    completed: Option<usize>,
}

impl Drop for Submit<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        let service = nanos(elapsed);
        let wait = nanos(self.wait);
        if owner::trace::enabled()
            && let Some(trace) = owner::trace::current()
        {
            record_request_device(&trace, self.op, self.wait, elapsed);
        }
        let mut state = self.queue.state.lock();
        state.inflight -= 1;
        state.bytes -= self.bytes;
        state.backgrounds -= usize::from(self.class == Class::Background);
        state.flushes -= usize::from(self.op.flush());
        if state.flushes == 0
            && let Some(start) = state.durable_busy_since.take()
        {
            state.durable_busy_ns = state.durable_busy_ns.saturating_add(nanos(start.elapsed()));
        }
        state.lanes[self.class as usize][self.op as usize].merge(DeviceIoCounters {
            operations: 1,
            failures: u64::from(self.completed.is_none()),
            requested_bytes: self.bytes as u64,
            completed_bytes: self.completed.unwrap_or(0) as u64,
            waited: u64::from(self.wakeups != 0),
            wakeups: self.wakeups,
            reparks: self.wakeups.saturating_sub(1),
            blocked_by_durable: u64::from(self.blocked_by_durable),
            wait_ns: wait,
            max_wait_ns: wait,
            service_ns: service,
        });
        state.wake_next(*self.limits);
    }
}

fn nanos(time: Duration) -> u64 {
    time.as_nanos().min(u64::MAX as u128) as u64
}
