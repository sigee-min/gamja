//! Opt-in request timelines, recorded when the last request lease drops.
mod tail;
use super::Class;
use std::{
    cell::RefCell,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Operation {
    Other,
    Put,
    Get,
    Read,
    Write,
    Flush,
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Stage {
    Admitted,
    BytesAdmitted,
    BodyReady,
    WorkerStart,
    WorkerDone,
    ReplyReady,
    ReplySent,
    SlotReleased,
    BytesReleased,
    StorageQueue,
    Storage,
    Receive,
    Send,
    SlotWait,
    SlotHeld,
    CommitQueue,
    DeviceQueue,
    Device,
    NfsStateWait,
    NfsStateHeld,
    NfsReadBody,
    HttpAdmitted,
    JournalQueue,
    IngressWait,
    BytesWait,
    ShardWriterWait,
    PutHashYield,
    GroupMutexWait,
    DurableDeviceQueue,
    DurableDevice,
    ApprovalQueue,
}

const PHASES: usize = Stage::ApprovalQueue as usize + 1;
static NEXT: AtomicU64 = AtomicU64::new(1);
pub const RESPONSE_ID_HEADER: &str = "x-gamja-io-trace";

#[derive(Default)]
struct BlockApproval {
    ready_ns: AtomicU64,
    claimed_ns: AtomicU64,
}

#[derive(Default)]
struct OwnerReplies {
    count: AtomicU32,
    first_shard: AtomicU32,
    first_id: AtomicU64,
    last_shard: AtomicU32,
    last_id: AtomicU64,
}

#[derive(Default)]
struct NfsWrite {
    received_ns: AtomicU64,
    replay_claim_ns: AtomicU64,
    authorized_ns: AtomicU64,
}

/// Process-local monotonic clock shared by diagnostics. Zero denotes an absent mark.
pub fn monotonic_ns() -> u64 {
    monotonic_at(Instant::now())
}

fn monotonic_at(at: Instant) -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    at.saturating_duration_since(*ORIGIN.get_or_init(|| at))
        .as_nanos()
        .min(u128::from(u64::MAX - 1)) as u64
        + 1
}

pub fn enabled() -> bool {
    !matches!(mode(), Mode::Off)
}

#[derive(Clone, Copy)]
enum Mode {
    Off,
    Live,
    Tail(u64),
}

fn mode() -> Mode {
    static MODE: OnceLock<Mode> = OnceLock::new();
    *MODE.get_or_init(|| {
        if let Some(threshold) = tail::threshold_us() {
            Mode::Tail(threshold)
        } else if std::env::var_os(crate::env::IO_REQUEST_TRACE).is_some_and(|value| value == "1") {
            Mode::Live
        } else {
            Mode::Off
        }
    })
}

pub fn joint_cow_probe_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED
        .get_or_init(|| std::env::var_os(crate::env::IO_JOINT_COW_PROBE).is_some_and(|v| v == "1"))
}

/// Report only failed reads, without keys, endpoints, or raw backend messages.
pub fn read_failure(stage: &str, expected: u64, accounted: u64, error: &crate::Error) {
    use crate::Error;
    let (category, io_kind) = match error {
        Error::Unauthorized => ("unauthorized", None),
        Error::InvalidArgument(_) => ("invalid_argument", None),
        Error::NotFound => ("not_found", None),
        Error::Conflict(_) | Error::DatasetRetiring => ("conflict", None),
        Error::Corruption(_) => ("corruption", None),
        Error::ResourceExhausted(_) | Error::FeatureNotActive => ("resource_exhausted", None),
        Error::OutcomeUnknown(_) => ("outcome_unknown", None),
        Error::Io(error) => ("io", Some(error.kind())),
        Error::Backend(_) => ("backend", None),
    };
    read_failure_event(stage, expected, accounted, category, io_kind);
}

pub fn read_io_failure(stage: &str, expected: u64, accounted: u64, error: &std::io::Error) {
    read_failure_event(stage, expected, accounted, "io", Some(error.kind()));
}

fn read_failure_event(
    stage: &str,
    expected: u64,
    accounted: u64,
    category: &str,
    io_kind: Option<std::io::ErrorKind>,
) {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if *ENABLED.get_or_init(|| {
        std::env::var_os(crate::env::IO_READ_FAILURE_PROBE).is_some_and(|v| v == "1")
    }) {
        eprintln!(
            "io_read_failure pid={} stage={stage} expected_bytes={expected} accounted_bytes={accounted} category={category} io_kind={io_kind:?}",
            std::process::id()
        );
    }
}

#[derive(Default)]
struct BlockingHandoff {
    submitted_ns: AtomicU64,
    started_ns: AtomicU64,
    worker_tid: AtomicU32,
}

#[cfg(target_os = "linux")]
fn guest_monotonic_ns() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

pub struct Trace {
    class: Class,
    id: u64,
    operation: AtomicU8,
    xid: AtomicU32,
    status: AtomicU32,
    start: Instant,
    wall_ns: u64,
    monotonic_start_ns: u64,
    memory_denial: AtomicU64,
    marks: [AtomicU64; PHASES],
    times: [AtomicU64; PHASES],
    block_approval: BlockApproval,
    owner_replies: OwnerReplies,
    nfs_write: NfsWrite,
    blocking: BlockingHandoff,
}

impl Trace {
    pub fn begin(class: Class, operation: Operation) -> Option<Arc<Self>> {
        enabled().then(|| {
            let start = Instant::now();
            Arc::new(Self {
                class,
                id: NEXT.fetch_add(1, Relaxed),
                operation: AtomicU8::new(operation as u8),
                xid: 0.into(),
                status: 0.into(),
                start,
                wall_ns: {
                    let (secs, nanos) = crate::time::now_parts();
                    secs.saturating_mul(1_000_000_000)
                        .saturating_add(u64::from(nanos))
                },
                monotonic_start_ns: monotonic_at(start),
                marks: Default::default(),
                times: Default::default(),
                block_approval: BlockApproval::default(),
                owner_replies: OwnerReplies::default(),
                nfs_write: NfsWrite::default(),
                blocking: BlockingHandoff::default(),
                memory_denial: 0.into(),
            })
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn xid(&self) -> u32 {
        self.xid.load(Relaxed)
    }
    pub fn set_xid(&self, xid: u32) {
        self.xid.store(xid, Relaxed);
    }
    pub fn set_status(&self, status: u32) {
        self.status.store(status, Relaxed);
    }
    pub fn set_operation(&self, operation: Operation) {
        self.operation.store(operation as u8, Relaxed);
    }
    pub fn mark(&self, stage: Stage) {
        self.marks[stage as usize].store(micros(self.start).saturating_add(1), Relaxed);
    }

    /// Linux CLOCK_MONOTONIC matches the guest tracefs mono clock.
    pub fn blocking_submitted(&self) {
        #[cfg(target_os = "linux")]
        self.blocking
            .submitted_ns
            .store(guest_monotonic_ns(), Relaxed);
    }

    pub fn blocking_started(&self) {
        #[cfg(target_os = "linux")]
        {
            self.blocking
                .started_ns
                .store(guest_monotonic_ns(), Relaxed);
            self.blocking
                .worker_tid
                .store(rustix::thread::gettid().as_raw_pid() as u32, Relaxed);
        }
    }

    pub fn mark_nfs_received(&self) {
        self.nfs_write.received_ns.store(monotonic_ns(), Relaxed);
    }

    pub fn mark_nfs_replay_claim(&self) {
        self.nfs_write
            .replay_claim_ns
            .store(monotonic_ns(), Relaxed);
    }

    pub fn mark_nfs_write_authorized(&self) {
        self.nfs_write.authorized_ns.store(monotonic_ns(), Relaxed);
    }

    pub fn mark_block_ready(&self, dispatched: bool) {
        let ready = monotonic_ns();
        self.block_approval.ready_ns.store(ready, Relaxed);
        if dispatched {
            self.block_approval.claimed_ns.store(ready, Relaxed);
        }
    }

    pub fn mark_block_claimed(&self) {
        if self.block_approval.ready_ns.load(Relaxed) != 0 {
            self.block_approval
                .claimed_ns
                .store(monotonic_ns(), Relaxed);
        }
    }

    pub fn span(self: &Arc<Self>, stage: Stage) -> Span {
        Span {
            trace: self.clone(),
            stage,
            start: Instant::now(),
        }
    }
    pub fn elapsed(&self, stage: Stage, duration: std::time::Duration) {
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;
        self.times[stage as usize].fetch_add(nanos, Relaxed);
    }

    /// Record the endpoints of this request's serial owner calls for trace correlation.
    pub fn record_owner_reply(&self, shard: u32, id: u64) {
        let replies = &self.owner_replies;
        if replies.count.fetch_add(1, Relaxed) == 0 {
            replies.first_shard.store(shard, Relaxed);
            replies.first_id.store(id, Relaxed);
        }
        replies.last_shard.store(shard, Relaxed);
        replies.last_id.store(id, Relaxed);
    }

    pub fn record_memory_denial(&self, requested: usize, available: usize) {
        let requested = requested.min(u32::MAX as usize) as u64;
        let available = available.min(u32::MAX as usize) as u64;
        self.memory_denial
            .store((requested << 32) | available, Relaxed);
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        let record = Record {
            id: self.id,
            class: self.class,
            operation: self.operation.load(Relaxed),
            xid: self.xid(),
            status: self.status.load(Relaxed),
            wall_ns: self.wall_ns,
            total_us: micros(self.start),
            monotonic_start_ns: self.monotonic_start_ns,
            denial: self.memory_denial.load(Relaxed),
            marks: self
                .marks
                .each_ref()
                .map(|mark| mark.load(Relaxed).saturating_sub(1)),
            times: self.times.each_ref().map(|time| time.load(Relaxed) / 1000),
            block_ready_ns: self.block_approval.ready_ns.load(Relaxed),
            block_claimed_ns: self.block_approval.claimed_ns.load(Relaxed),
            owner_reply_count: self.owner_replies.count.load(Relaxed),
            first_owner_shard: self.owner_replies.first_shard.load(Relaxed),
            first_owner_id: self.owner_replies.first_id.load(Relaxed),
            last_owner_shard: self.owner_replies.last_shard.load(Relaxed),
            last_owner_id: self.owner_replies.last_id.load(Relaxed),
            nfs_body_ready_ns: self.nfs_write.received_ns.load(Relaxed),
            nfs_replay_claim_ns: self.nfs_write.replay_claim_ns.load(Relaxed),
            nfs_write_auth_ns: self.nfs_write.authorized_ns.load(Relaxed),
            blocking_submitted_ns: self.blocking.submitted_ns.load(Relaxed),
            blocking_started_ns: self.blocking.started_ns.load(Relaxed),
            blocking_worker_tid: self.blocking.worker_tid.load(Relaxed),
        };
        if let Mode::Tail(threshold) = mode() {
            tail::record(record, threshold);
        } else {
            eprintln!("{record}");
        }
    }
}

#[cfg_attr(test, derive(Default))]
struct Record {
    id: u64,
    class: Class,
    operation: u8,
    xid: u32,
    status: u32,
    wall_ns: u64,
    total_us: u64,
    monotonic_start_ns: u64,
    denial: u64,
    marks: [u64; PHASES],
    times: [u64; PHASES],
    block_ready_ns: u64,
    block_claimed_ns: u64,
    owner_reply_count: u32,
    first_owner_shard: u32,
    first_owner_id: u64,
    last_owner_shard: u32,
    last_owner_id: u64,
    nfs_body_ready_ns: u64,
    nfs_replay_claim_ns: u64,
    nfs_write_auth_ns: u64,
    blocking_submitted_ns: u64,
    blocking_started_ns: u64,
    blocking_worker_tid: u32,
}

impl std::fmt::Display for Record {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let at = |stage: Stage| self.marks[stage as usize];
        let time = |stage: Stage| self.times[stage as usize];
        let op = ["other", "put", "get", "read", "write", "flush"][self.operation as usize];
        let denial = self.denial;
        write!(
            formatter,
            "io_request pid={} id={} class={} op={op} xid={} status={} wall_ns={} total_us={} admitted_us={} bytes_admitted_us={} body_ready_us={} worker_start_us={} worker_done_us={} reply_ready_us={} reply_sent_us={} slot_released_us={} bytes_released_us={} storage_queue_us={} storage_us={} receive_us={} send_us={} slot_wait_us={} slot_held_us={} commit_queue_us={} device_queue_us={} device_us={} denied_memory_bytes={} available_memory_bytes={} block_ready_ns={} block_claimed_ns={} nfs_state_wait_us={} nfs_state_held_us={} nfs_read_body_us={} mono_start_ns={} nfs_body_ready_ns={} nfs_replay_claim_ns={} nfs_write_auth_ns={} http_admitted_us={} journal_queue_us={} ingress_wait_us={} bytes_wait_us={} shard_writer_wait_us={} owner_reply_count={} first_owner_shard={} first_owner_id={} last_owner_shard={} last_owner_id={} blocking_submitted_ns={} blocking_started_ns={} blocking_worker_tid={} put_hash_yield_us={} group_mutex_wait_us={} durable_device_queue_us={} durable_device_us={} approval_queue_us={}",
            std::process::id(),
            self.id,
            self.class.name(),
            self.xid,
            self.status,
            self.wall_ns,
            self.total_us,
            at(Stage::Admitted),
            at(Stage::BytesAdmitted),
            at(Stage::BodyReady),
            at(Stage::WorkerStart),
            at(Stage::WorkerDone),
            at(Stage::ReplyReady),
            at(Stage::ReplySent),
            at(Stage::SlotReleased),
            at(Stage::BytesReleased),
            time(Stage::StorageQueue),
            time(Stage::Storage),
            time(Stage::Receive),
            time(Stage::Send),
            time(Stage::SlotWait),
            time(Stage::SlotHeld),
            time(Stage::CommitQueue),
            time(Stage::DeviceQueue),
            time(Stage::Device),
            denial >> 32,
            denial as u32,
            self.block_ready_ns,
            self.block_claimed_ns,
            time(Stage::NfsStateWait),
            time(Stage::NfsStateHeld),
            time(Stage::NfsReadBody),
            self.monotonic_start_ns,
            self.nfs_body_ready_ns,
            self.nfs_replay_claim_ns,
            self.nfs_write_auth_ns,
            at(Stage::HttpAdmitted),
            time(Stage::JournalQueue),
            time(Stage::IngressWait),
            time(Stage::BytesWait),
            time(Stage::ShardWriterWait),
            self.owner_reply_count,
            self.first_owner_shard,
            self.first_owner_id,
            self.last_owner_shard,
            self.last_owner_id,
            self.blocking_submitted_ns,
            self.blocking_started_ns,
            self.blocking_worker_tid,
            time(Stage::PutHashYield),
            time(Stage::GroupMutexWait),
            time(Stage::DurableDeviceQueue),
            time(Stage::DurableDevice),
            time(Stage::ApprovalQueue),
        )
    }
}

fn micros(since: Instant) -> u64 {
    (since.elapsed().as_micros()).min(u64::MAX as u128) as u64
}

pub struct Span {
    trace: Arc<Trace>,
    stage: Stage,
    start: Instant,
}
impl Drop for Span {
    fn drop(&mut self) {
        self.trace.elapsed(self.stage, self.start.elapsed());
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Trace>>> = const { RefCell::new(None) };
}
pub fn current() -> Option<Arc<Trace>> {
    CURRENT.with(|trace| trace.borrow().clone())
}
pub fn with_trace<T>(trace: Option<Arc<Trace>>, work: impl FnOnce() -> T) -> T {
    if trace.is_none() {
        return work();
    }
    struct Restore(Option<Arc<Trace>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.replace(self.0.take());
        }
    }
    let _restore = Restore(CURRENT.replace(trace));
    work()
}
