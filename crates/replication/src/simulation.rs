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

#[cfg(test)]
#[test]
fn lane_protocol_orders() {
    use crate::lane::{Event::*, Role, RoundKind::*, State as Lane};
    use contracts::replication::AuthorityTerm as Term;
    use std::collections::{HashSet, VecDeque};
    let candidate = |n| ReplicaId([n; 16]);
    let elect = |s: &mut Lane, t| {
        s.transition(Observe(t, Some(candidate(1)))).unwrap();
        s.transition(Establish(s.ticket)).unwrap();
        assert!(s.writable().is_err());
        s.transition(Barrier(s.ticket)).unwrap();
        s.transition(Install(t)).unwrap();
    };
    let (mut states, mut transitions) = (0, 0);
    let mut start = Lane::default();
    elect(&mut start, Term(1));
    let held = start.ticket;
    for voters in 1..=3u8 {
        for cause in [
            Fence("disk".into()),
            Fail,
            Restrict(true, false),
            StepDown(held),
            Drain(held),
        ] {
            let mut queue = VecDeque::from([(
                (start.clone(), [0u8; 3], 0u32, Vec::new(), 0u8),
                Vec::<u8>::new(),
            )]);
            let mut seen = HashSet::new();
            while let Some((state, path)) = queue.pop_front() {
                if !seen.insert(state.clone()) {
                    continue;
                }
                states += 1;
                let before = &state.0;
                let mut repaired = before.clone();
                let recover = |s: &mut Lane| {
                    let old = std::mem::take(s);
                    s.ticket.generation = old.ticket.generation;
                    s.transition(Observe(old.ticket.term, old.vote)).unwrap();
                    s.transition(Recover(old.applied, old.committed, old.proposed))
                        .unwrap();
                };
                recover(&mut repaired);
                if repaired.committed > repaired.applied {
                    repaired.transition(Applied(repaired.committed)).unwrap()
                }
                if repaired.proposed.is_some() {
                    repaired.transition(Truncated(repaired.committed)).unwrap()
                }
                // A lost campaign persisted a vote on just one lane.
                let mut sibling = start.clone();
                let partial = before.ticket.term.next().unwrap();
                sibling
                    .transition(Observe(partial, Some(candidate(2))))
                    .unwrap();
                recover(&mut sibling);
                let term =
                    crate::election::campaign_term([repaired.ticket.term, sibling.ticket.term])
                        .unwrap();
                elect(&mut repaired, term);
                elect(&mut sibling, term);
                assert!(
                    sibling.transition(Publish(sibling.ticket)).is_ok(),
                    "{path:?}"
                );
                assert!(
                    repaired.transition(Publish(repaired.ticket)).is_ok()
                        && repaired.applied >= before.committed,
                    "{path:?}"
                );
                if path.len() == 10 {
                    continue;
                }
                for e in (1..16 + voters * 2).chain(22..28).chain([0]) {
                    let (mut s, mut votes, mut used, mut job, mut leader) = state.clone();
                    if used & (1 << e) != 0 {
                        continue;
                    }
                    let mut trace = path.clone();
                    trace.push(e);
                    let check = |ok: bool| assert!(ok, "{voters} {cause:?} {trace:?}");
                    match e {
                        0 => {
                            let mut lanes =
                                [s.clone(), start.clone(), start.clone(), start.clone()];
                            let width = if matches!(cause, Fence(_) | Fail) {
                                2
                            } else {
                                1
                            };
                            for lane in &mut lanes[..width] {
                                let _ = lane.transition(cause.clone());
                            }
                            for lane in &mut lanes[width..] {
                                for event in [
                                    Publish(held),
                                    Append(held, 1),
                                    Quorum(held, 1),
                                    Applied(1),
                                    Complete,
                                ] {
                                    check(lane.transition(event).is_ok())
                                }
                            }
                            let l = &lanes[0];
                            check(match cause {
                                Fail => l.failed,
                                Fence(_) => l.disk.is_some(),
                                Restrict(..) => {
                                    l.restricted
                                        && l.role == before.role
                                        && l.ticket == before.ticket
                                }
                                Drain(_) => l.writable().is_err() || before.ticket != held,
                                _ => true,
                            });
                            if width == 2 || matches!(cause,StepDown(t) if before.ticket==t) {
                                check(l.ticket != before.ticket)
                            }
                            if width == 2 {
                                check(lanes[..2].iter().all(|l| l.writable().is_err()))
                            }
                            s = lanes[0].clone();
                        }
                        1 if used & 1 != 0 => {
                            s.transition(Restrict(false, false)).unwrap();
                            check(
                                !s.restricted
                                    && s.disk == before.disk
                                    && s.failed == before.failed
                                    && s.role == before.role,
                            );
                        }
                        2 => s.transition(Follow).unwrap(),
                        3 => {
                            recover(&mut s);
                            job.clear();
                            check(
                                s.writable().is_err()
                                    && !s.failed
                                    && s.disk.is_none()
                                    && s.vote == before.vote,
                            )
                        }
                        4 | 5 => {
                            let t = if e == 4 { held } else { s.ticket };
                            let ok = s.transition(Publish(t)).is_ok();
                            check(
                                ok == (before.role == Role::Leading
                                    && before.disk.is_none()
                                    && !before.failed
                                    && t == before.ticket
                                    && before.pending.is_none()),
                            );
                            if ok {
                                job.push(t)
                            }
                        }
                        6 | 22
                            if !job.is_empty()
                                && s.proposed.is_none()
                                && (e == 6 || s.applied == 1) =>
                        {
                            check(s.transition(Append(job[0], s.committed + 1)).is_ok())
                        }
                        25 | 26
                            if let Some((t, n)) = s.proposed
                                && !job.is_empty()
                                && n == u64::from(e - 24) =>
                        {
                            let admitted = s.transition(Round(t, Publication(n))).is_ok();
                            check(
                                admitted
                                    == (s.ticket == t
                                        && matches!(s.role, Role::Leading | Role::Draining)),
                            );
                            if !admitted {
                                continue;
                            }
                            if s.role == Role::Draining {
                                check(s.transition(Round(t, Admission)).is_err());
                                check(s.transition(Round(t, Internal)).is_err());
                            }
                        }
                        7 if voters > 1
                            && let Some((t, n)) = s.proposed
                            && n > s.committed
                            && used & (1 << (24 + n)) != 0 =>
                        {
                            check(s.transition(Delay(t, n)).is_ok());
                            check(s.writable().is_err());
                        }
                        8 if let Some((t, n)) = s.pending => {
                            check(s.transition(Order).is_ok());
                            s.transition(Ordered).unwrap();
                            check(s.transition(Resend(t, n + 1)).is_err());
                            check(
                                s.transition(Resend(t, n)).is_ok()
                                    == (s.role == Role::Leading && s.ticket == t),
                            );
                        }
                        9 | 23
                            if let Some((t, n)) = s.proposed
                                && (e == 9) == (n == 1)
                                && used & (1 << (24 + n)) != 0 =>
                        {
                            check(s.transition(Quorum(t, n + 1)).is_err());
                            s.transition(Quorum(t, n)).unwrap();
                            if !job.is_empty() {
                                s.transition(Settled).unwrap();
                            }
                            check(s.committed == n);
                        }
                        // A second journal worker takes the order slot before the
                        // first projection is reported to the lane.
                        27 if s.committed == 1 && s.applied == 0 && s.writable().is_ok() => {
                            check(s.transition(Order).is_err());
                            check(s.writable().is_ok());
                        }
                        10 | 24 if s.committed > s.applied && (e == 10) == (s.committed == 1) => {
                            let n = s.committed;
                            check(s.transition(Applied(n)).is_ok());
                            check(s.transition(Applied(n)).is_err() && s.applied == n);
                            check(s.transition(Order).is_ok());
                            s.transition(Ordered).unwrap();
                            if job.pop().is_some() {
                                check(s.transition(Complete).is_ok())
                            }
                        }
                        11 if leader == 1 && s.ticket.term < Term(2) && !s.failed => {
                            s.transition(Observe(Term(2), Some(candidate(1)))).unwrap();
                            let won = s.transition(Establish(s.ticket)).is_ok();
                            check(
                                won == (!s.restricted && s.disk.is_none() && job.is_empty())
                                    && s.writable().is_err(),
                            );
                        }
                        12 if s.role == Role::Establishing && s.proposed.is_none() => {
                            check(s.transition(Barrier(s.ticket)).is_ok() == !s.restricted);
                        }
                        13 if s.role == Role::Elected => {
                            check(s.transition(Install(Term(2))).is_ok() == !s.restricted);
                        }
                        14 if s.proposed.is_some() && leader == 2 => {
                            check(s.transition(Truncated(0)).is_ok() == (s.committed == 0))
                        }
                        15 if s.pending.is_some() => check(s.writable().is_err()),
                        16..22 => {
                            let i = usize::from((e - 16) / 2);
                            let id = 1 + e % 2;
                            let mut ballot = Lane::default();
                            let prior = (votes[i] > 0).then(|| candidate(votes[i]));
                            ballot.transition(Observe(Term(2), prior)).unwrap();
                            let vote = Observe(Term(2), Some(candidate(id)));
                            if ballot.transition(vote).is_err() {
                                continue;
                            }
                            check(votes[i] == 0);
                            votes[i] = id;
                            if votes.iter().filter(|&&v| v == id).count()
                                >= contracts::replication::quorum_size(voters.into())
                            {
                                check(leader == 0 || leader == id);
                                leader = id;
                            }
                        }
                        _ => continue,
                    }
                    check(
                        s.ticket.term >= before.ticket.term
                            && s.committed >= before.committed
                            && s.applied <= s.committed,
                    );
                    let mut stale = s.ticket;
                    stale.generation += 1;
                    check(s.transition(Publish(stale)).is_err());
                    check(s.transition(Observe(Term::ZERO, None)).is_err());
                    if s.role == Role::Establishing {
                        check(s.transition(Install(s.ticket.term)).is_err())
                    }

                    used |= 1 << e;
                    transitions += 1;
                    queue.push_back(((s, votes, used, job, leader), trace))
                }
            }
        }
    }
    eprintln!("lane states {states} transitions {transitions}");
}
