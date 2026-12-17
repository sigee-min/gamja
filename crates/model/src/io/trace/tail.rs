use super::{Class, Record};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Once, OnceLock},
    thread,
    time::{Duration, Instant},
};

const RECORDS: usize = 128;
const RECENT: usize = RECORDS - Class::ALL.len();
const COOLDOWN: Duration = Duration::from_secs(1);

pub(super) fn threshold_us() -> Option<u64> {
    std::env::var(crate::env::IO_REQUEST_TAIL_US)
        .ok()?
        .parse()
        .ok()
        .filter(|minimum| *minimum > 0)
}

struct Tail {
    recent: VecDeque<Record>,
    spare: Option<VecDeque<Record>>,
    queued: Option<Capture>,
    peaks: [Option<Record>; Class::ALL.len()],
    pending: bool,
    last_capture: Option<Instant>,
}

impl Tail {
    fn new() -> Self {
        Self {
            recent: VecDeque::with_capacity(RECORDS),
            spare: Some(VecDeque::with_capacity(RECORDS)),
            queued: None,
            peaks: Default::default(),
            pending: false,
            last_capture: None,
        }
    }

    fn push(&mut self, record: Record, threshold: u64, now: Instant) -> Option<Capture> {
        if self.recent.len() == RECENT
            && let Some(evicted) = self.recent.pop_front()
            && evicted.total_us >= threshold
        {
            let peak = &mut self.peaks[evicted.class as usize];
            if peak
                .as_ref()
                .is_none_or(|prior| evicted.total_us > prior.total_us)
            {
                *peak = Some(evicted);
            }
        }
        self.pending |= record.total_us >= threshold;
        self.recent.push_back(record);
        if !self.pending
            || self
                .last_capture
                .is_some_and(|last| now.saturating_duration_since(last) < COOLDOWN)
        {
            return None;
        }
        // While the output thread owns the other buffer, continue recording
        // recent requests and preserve evicted peaks in this buffer.
        let spare = self.spare.take()?;
        self.last_capture = Some(now);
        self.pending = false;
        let mut records = std::mem::replace(&mut self.recent, spare);
        records.extend(self.peaks.iter_mut().filter_map(Option::take));
        let trigger_id = records.iter().max_by_key(|item| item.total_us)?.id;
        Some(Capture {
            trigger_id,
            records,
        })
    }

    fn recycle(&mut self, mut capture: Capture) {
        capture.records.clear();
        self.spare = Some(capture.records);
    }
}

struct Capture {
    trigger_id: u64,
    records: VecDeque<Record>,
}

struct Recorder {
    state: Mutex<Tail>,
    ready: Condvar,
}

impl Recorder {
    fn new() -> Self {
        Self {
            state: Mutex::new(Tail::new()),
            ready: Condvar::new(),
        }
    }

    fn record(&self, record: Record, threshold: u64, now: Instant) -> bool {
        let Some(mut state) = self.state.try_lock() else {
            return false;
        };
        if let Some(capture) = state.push(record, threshold, now) {
            state.queued = Some(capture);
            drop(state);
            self.ready.notify_one();
            return true;
        }
        false
    }

    fn write_one(&self, write: impl FnOnce(&Capture)) {
        let mut state = self.state.lock();
        let capture = loop {
            if let Some(capture) = state.queued.take() {
                break capture;
            }
            self.ready.wait(&mut state);
        };
        drop(state);
        write(&capture);
        self.state.lock().recycle(capture);
    }
}

pub(super) fn record(record: Record, threshold: u64) {
    static RECORDER: OnceLock<Recorder> = OnceLock::new();
    static START: Once = Once::new();
    let recorder = RECORDER.get_or_init(Recorder::new);
    if recorder.record(record, threshold, Instant::now()) {
        START.call_once(|| {
            let _ = thread::Builder::new()
                .name("gamja-io-tail".into())
                .stack_size(128 * 1024)
                .spawn(move || {
                    loop {
                        recorder.write_one(emit);
                    }
                });
        });
    }
}

fn emit(capture: &Capture) {
    let stderr = io::stderr();
    let mut writer = io::BufWriter::new(stderr.lock());
    let _ = writeln!(
        writer,
        "io_request_tail pid={} trigger_id={} records={}",
        std::process::id(),
        capture.trigger_id,
        capture.records.len()
    );
    for item in &capture.records {
        let _ = writeln!(writer, "{item}");
    }
    let _ = writer.flush();
}

