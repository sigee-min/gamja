//! Process-local diagnostics for isolated real-sync tests. No payload, address,
//! path or error string is accepted by the recorder.
#[cfg(not(debug_assertions))]
compile_error!("test-diagnostics must never be enabled in release builds");

use parking_lot::Mutex;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::Write as _,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

const ACTIVE_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Queue,
    ReplicateRpc,
    ReadFenceRpc,
    Quorum,
    ApplyWait,
    ApplyHold,
    Archive,
    ArchiveSync,
    DeviceSync,
    SyncBatch,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Context {
    pub round: u64,
    pub peer: [u8; 16],
    pub group: [u8; 16],
    pub term: u64,
    pub order: u64,
    pub read: bool,
}

thread_local! {
    static CURRENT: Cell<Context> = const { Cell::new(Context {
        round: 0, peer: [0; 16], group: [0; 16], term: 0, order: 0, read: false,
    }) };
}

pub struct Scope(Context);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.set(self.0);
    }
}

pub fn current() -> Context {
    CURRENT.get()
}

impl Context {
    pub fn enter(self) -> Scope {
        Scope(CURRENT.replace(self))
    }

    pub fn new_round(mut self) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.round = NEXT.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// Both agents run in the same test process. Match the incoming request
    /// against the active per-peer sender without changing anything on the wire.
    pub fn incoming(self) -> Scope {
        if let Some(trace) = trace() {
            let state = trace.state.lock();
            for event in &state.active {
                if matches!(event.stage, Stage::ReadFenceRpc | Stage::ReplicateRpc)
                    && (Context {
                        round: 0,
                        ..event.context
                    }) == self
                {
                    return event.context.enter();
                }
            }
        }
        self.enter()
    }
}

#[derive(Clone, Copy)]
struct Event {
    id: u64,
    stage: Stage,
    context: Context,
    start: Instant,
}

// Keep the latest completion too: the slowest sample may have come from
// an unrelated round, especially during startup.
#[derive(Clone)]
struct Completed {
    count: u64,
    slowest: (Event, u128),
    latest: (Event, u128),
}

#[derive(Clone, Default)]
struct State {
    next: u64,
    active: Vec<Event>,
    // Completion churn must never evict a blocked call.
    completed: BTreeMap<Stage, Completed>,
    dropped: u64,
    reported: BTreeSet<Failure>,
}

struct Trace {
    test: String,
    epoch: Instant,
    state: Mutex<State>,
}

static TRACE: OnceLock<Option<Trace>> = OnceLock::new();

fn trace() -> Option<&'static Trace> {
    TRACE
        .get_or_init(|| {
            // nextest and the restart fixture run one exact case per process.
            let args = std::env::args_os().skip(1).collect::<Vec<_>>();
            if std::env::var_os(model::env::TEST_FAST_SYNC)? != "0"
                || !args.iter().any(|arg| arg == "--exact")
            {
                return None;
            }
            let test = args.iter().filter_map(|s| s.to_str()).find(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_:".contains(&b))
            })?;
            // Only isolated real-sync children install a hook. Preserve libtest's
            // own panic output and never include the panic payload here.
            if !std::thread::panicking() {
                let previous = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    report(Failure::Test);
                    previous(info);
                }));
            }
            Some(Trace {
                test: model::text::truncate_utf8(test, 160).to_owned(),
                epoch: Instant::now(),
                state: Mutex::default(),
            })
        })
        .as_ref()
}

pub struct Span(Option<u64>);

pub fn start(stage: Stage) -> Span {
    start_for(stage, current())
}

pub fn start_for(stage: Stage, context: Context) -> Span {
    let Some(trace) = trace() else {
        return Span(None);
    };
    let mut state = trace.state.lock();
    if state.active.len() == ACTIVE_LIMIT {
        state.dropped += 1;
        return Span(None);
    }
    state.next += 1;
    let id = state.next;
    state.active.push(Event {
        id,
        stage,
        context,
        start: Instant::now(),
    });
    Span(Some(id))
}

impl Drop for Span {
    fn drop(&mut self) {
        let Some(id) = self.0 else { return };
        let Some(trace) = trace() else { return };
        let mut state = trace.state.lock();
        if let Some(index) = state.active.iter().position(|e| e.id == id) {
            let event = state.active.swap_remove(index);
            let elapsed = event.start.elapsed().as_micros();
            let sample = (event, elapsed);
            let stats = state.completed.entry(event.stage).or_insert(Completed {
                count: 0,
                slowest: sample,
                latest: sample,
            });
            stats.count += 1;
            stats.latest = sample;
            if elapsed >= stats.slowest.1 {
                stats.slowest = sample;
            }
        }
    }
}

impl Event {
    fn describe(&self, epoch: Instant, elapsed: u128, out: &mut String) {
        let ctx = self.context;
        let _ = writeln!(
            out,
            "{:?} round={} peer={} group={} term={} order={} read={} start_us={} elapsed_us={elapsed}",
            self.stage,
            ctx.round,
            model::hex::encode(&ctx.peer),
            model::hex::encode(&ctx.group),
            ctx.term,
            ctx.order,
            ctx.read,
            self.start.duration_since(epoch).as_micros()
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Failure {
    Timeout,
    Quorum,
    Test,
}

pub fn report(reason: Failure) {
    let Some(Some(trace)) = TRACE.get() else {
        return;
    };
    // Reserve one snapshot per reason. An expected quorum rejection must
    // not consume the timeout report, and repeated failures stay bounded.
    let (now, state) = {
        let mut state = if std::thread::panicking() {
            let Some(state) = trace.state.try_lock() else {
                return;
            };
            state
        } else {
            trace.state.lock()
        };
        if !state.reported.insert(reason) {
            return;
        }
        (Instant::now(), state.clone())
    };
    let mut out = format!(
        "durability test={} pid={} reason={reason:?} at_us={} dropped={}\n",
        trace.test,
        std::process::id(),
        now.duration_since(trace.epoch).as_micros(),
        state.dropped
    );
    for event in &state.active {
        out.push_str("outstanding ");
        event.describe(
            trace.epoch,
            now.duration_since(event.start).as_micros(),
            &mut out,
        );
    }
    for stats in state.completed.values() {
        let (event, max) = stats.slowest;
        let _ = write!(out, "completed count={} max ", stats.count);
        event.describe(trace.epoch, max, &mut out);
        let (latest, elapsed) = stats.latest;
        if latest.id != event.id {
            out.push_str("latest ");
            latest.describe(trace.epoch, elapsed, &mut out);
        }
    }
    // Inherited stderr goes straight to nextest capture, even on child failure.
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(out.as_bytes());
    let _ = stderr.flush();
}
