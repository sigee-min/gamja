//! Deterministic drivers for real quorum RPCs and ordered journal writes.
//! No storage decisions are made here. Trace positions are insertion serials.
use crate::{Network, Timer};
use contracts::replication::{ReplicaId, ReplicatedBatch, ReplicatedEntry};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, io, sync::Arc};
use volume::device::JournalDisk;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    pub seed: u64,
    pub build: String,
    pub topology: String,
    pub events: Vec<(u64, Event)>,
    /// Number of events in the shortest prefix rejected by the client oracle.
    pub first_divergence: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    Draw(u64),
    Action(String),
    Link([u8; 16], [u8; 16], Link),
    Packet([u8; 16], [u8; 16], u64),
    Deliver(usize),
    Arm(Cut),
    Stage(u64, usize),
    Sync(u64, usize),
    Crash(usize),
    Observe(Vec<u8>, Option<Vec<u8>>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Link {
    Open,
    Partition,
    LoseNext,
    PassOnce,
    LoseReply,
    DuplicateNext,
    Delay(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cut {
    BeforeSync,
    LostCompletion { after: usize },
    Delay(u64),
}

type Packet = Box<dyn FnOnce() + Send>;

struct State {
    trace: Trace,
    replay: Option<Trace>,
    random: u64,
    now: u64,
    pending: BTreeMap<(u64, usize), Packet>,
    links: BTreeMap<(ReplicaId, ReplicaId), Link>,
    leaders: BTreeMap<([u8; 16], u64), ReplicaId>,
    committed: BTreeMap<([u8; 16], u64), ReplicatedEntry>,
    volatile: Vec<u8>,
    cut: Option<Cut>,
}

impl State {
    fn record(&mut self, event: Event) -> usize {
        let index = self.trace.events.len();
        self.trace.events.push((self.now, event));
        if let Some(expected) = &self.replay {
            assert_eq!(
                expected.events.get(index),
                self.trace.events.last(),
                "prefix {:?}",
                self.trace
            );
        }
        index
    }

    fn draw(&mut self) -> u64 {
        let value = if let Some(trace) = &self.replay {
            let Event::Draw(n) = trace.events[self.trace.events.len()].1 else {
                panic!("missing draw after {:?}", self.trace);
            };
            n
        } else {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            self.random
        };
        self.record(Event::Draw(value));
        value
    }
}

pub struct Simulation(Mutex<State>);

impl fmt::Debug for Simulation {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.lock().trace.fmt(out)
    }
}

impl Simulation {
    pub fn new(seed: u64, topology: &str) -> Arc<Self> {
        assert_ne!(seed, 0);
        Arc::new(Self(Mutex::new(State {
            trace: Trace {
                seed,
                build: format!(
                    "{}-{}",
                    env!("CARGO_PKG_VERSION"),
                    option_env!("GAMJA_SIM_BUILD").unwrap_or("local")
                ),
                topology: topology.into(),
                events: Vec::new(),
                first_divergence: None,
            },
            random: seed,
            replay: None,
            now: 0,
            pending: BTreeMap::new(),
            links: BTreeMap::new(),
            leaders: BTreeMap::new(),
            committed: BTreeMap::new(),
            volatile: Vec::new(),
            cut: None,
        })))
    }

    pub fn replay(trace: Trace) -> Arc<Self> {
        let sim = Self::new(trace.seed, &trace.topology);
        sim.0.lock().replay = Some(trace);
        sim
    }

    pub fn trace(&self) -> Trace {
        self.0.lock().trace.clone()
    }

    pub fn delay(&self, lo: u64, hi: u64) -> std::time::Duration {
        crate::election::election_timeout(lo, hi, || self.0.lock().draw())
    }

    pub fn action(&self, name: &str) {
        self.0.lock().record(Event::Action(name.into()));
    }

    pub fn link(&self, source: ReplicaId, peer: ReplicaId, link: Link) {
        let mut s = self.0.lock();
        s.record(Event::Link(source.0, peer.0, link));
        s.links.insert((source, peer), link);
    }

    pub fn arm(&self, cut: Cut) {
        let mut s = self.0.lock();
        s.record(Event::Arm(cut));
        s.cut = Some(cut);
    }

    /// The caller drops the real runtimes and reopens their durable images.
    pub fn crash(&self) -> usize {
        let mut s = self.0.lock();
        let lost = s.volatile.len();
        s.record(Event::Crash(lost));
        s.volatile.clear();
        s.pending.clear();
        s.cut = None;
        lost
    }
}

impl model::time::Clock for Simulation {
    fn now_ms(&self) -> u64 {
        self.now()
    }
}

impl Timer for Simulation {
    fn now(&self) -> u64 {
        self.0.lock().now
    }

    fn run_until(&self, deadline: u64) {
        loop {
            let mut s = self.0.lock();
            let Some(entry) = s
                .pending
                .first_entry()
                .filter(|entry| entry.key().0 <= deadline)
            else {
                s.now = s.now.max(deadline);
                return;
            };
            let ((at, id), packet) = entry.remove_entry();
            s.now = s.now.max(at);
            s.record(Event::Deliver(id));
            drop(s);
            packet();
        }
    }
}

impl Network for Simulation {
    fn elected(&self, config: &crate::QuorumConfig, log: &crate::ReplicatedLog) {
        let group = config.group.0;
        let mut state = self.0.lock();
        let key = (group, config.term.0);
        assert_eq!(
            *state.leaders.entry(key).or_insert(config.replica),
            config.replica,
            "two leaders in {key:?}"
        );
        let entries: Vec<_> = state
            .committed
            .range((group, 0)..=(group, u64::MAX))
            .map(|(_, entry)| entry.clone())
            .collect();
        drop(state);
        let last = log.last_log().map_or(0, |cursor| cursor.order);
        for entry in entries {
            assert!(
                last >= entry.order,
                "lost acknowledged order {}",
                entry.order
            );
            if entry.order >= log.archive().earliest_retained_order() {
                let held = log.read(
                    entry.order - 1,
                    1,
                    contracts::replication::MAX_FETCH_LOG_BYTES,
                );
                assert!(
                    held.is_ok_and(|slice| slice.batches[0].entries[0] == entry),
                    "overwritten decision"
                );
            }
        }
    }

    fn committed(&self, batch: &ReplicatedBatch) {
        let mut state = self.0.lock();
        for entry in &batch.entries {
            let key = (batch.group.0, entry.order);
            assert_eq!(
                state.committed.entry(key).or_insert_with(|| entry.clone()),
                entry
            );
        }
    }

    fn send(&self, source: ReplicaId, peer: ReplicaId, deliver: Arc<dyn Fn(bool) + Send + Sync>) {
        let mut s = self.0.lock();
        let link = s.links.get(&(source, peer)).copied().unwrap_or(Link::Open);
        if link == Link::PassOnce {
            s.links.insert((source, peer), Link::Partition);
        }
        if matches!(link, Link::LoseNext | Link::DuplicateNext) {
            s.links.remove(&(source, peer));
        }
        if matches!(link, Link::Partition | Link::LoseNext) {
            s.record(Event::Packet(source.0, peer.0, 0));
            return;
        }
        for duplicate in [false, true]
            .into_iter()
            .take(1 + usize::from(link == Link::DuplicateNext))
        {
            let delay = match link {
                Link::Delay(ms) => ms,
                _ => crate::election::election_timeout(1, 10, || s.draw()).as_millis() as u64,
            };
            let at = s.now + delay;
            let serial = s.record(Event::Packet(source.0, peer.0, at));
            let deliver = deliver.clone();
            s.pending.insert(
                (at, serial),
                Box::new(move || deliver(duplicate || link == Link::LoseReply)),
            );
        }
    }
}

impl JournalDisk for Simulation {
    fn stage(&self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let mut s = self.0.lock();
        s.record(Event::Stage(offset, bytes.len()));
        assert!(s.volatile.is_empty());
        s.volatile.extend_from_slice(bytes);
        if s.cut == Some(Cut::BeforeSync) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    fn complete(&self, offset: u64, written: usize) -> io::Result<()> {
        let mut s = self.0.lock();
        s.record(Event::Sync(offset, written));
        s.volatile.clear();
        match s.cut.take() {
            Some(Cut::LostCompletion { after: 0 }) => return Err(io::ErrorKind::TimedOut.into()),
            Some(Cut::LostCompletion { after }) => {
                s.cut = Some(Cut::LostCompletion { after: after - 1 })
            }
            Some(Cut::Delay(ms)) => s.now += ms,
            _ => {}
        }
        Ok(())
    }
}

/// Independent client history. Never infer a successful response from a durable log cursor.
#[derive(Default)]
pub struct History {
    terminal: BTreeMap<u64, bool>,
    live: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl History {
    pub fn complete(&mut self, id: u64, key: &[u8], value: Option<&[u8]>, accepted: bool) {
        if let Some(old) = self.terminal.insert(id, accepted) {
            assert_eq!(old, accepted, "conflicting terminal response for {id}");
        } else if accepted {
            match value {
                Some(bytes) => {
                    self.live.insert(key.to_vec(), bytes.to_vec());
                }
                None => {
                    self.live.remove(key);
                }
            }
        }
    }

    pub fn check(&self, sim: &Simulation, key: &[u8], actual: Option<&[u8]>) -> bool {
        let mut state = sim.0.lock();
        let index = state.record(Event::Observe(key.to_vec(), actual.map(<[u8]>::to_vec)));
        let matches = self.live.get(key).map(Vec::as_slice) == actual;
        if !matches {
            state.trace.first_divergence.get_or_insert(index + 1);
        }
        matches
    }
}
