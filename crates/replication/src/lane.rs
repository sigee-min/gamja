//! One lane owns the right to propose. The journal owns the bytes.
use crate::QuorumCoordinator;
use contracts::replication::{AuthorityTerm as Term, Configuration, ReplicaId, ReplicatedBatch};
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Clone, Copy, Default, Debug, Hash, PartialEq, Eq)]
pub enum Role {
    #[default]
    Standalone,
    Follower,
    Establishing,
    Elected,
    Leading,
    Draining,
    Withdrawn,
}
#[derive(Clone, Copy, Default, Debug, Hash, PartialEq, Eq)]
pub struct Ticket {
    pub term: Term,
    pub generation: u64,
}

#[derive(Clone, Default, Debug, Hash, PartialEq, Eq)]
pub struct State {
    pub ticket: Ticket,
    pub role: Role,
    pub vote: Option<ReplicaId>,
    pub confirmed: Term,
    pub disk: Option<String>,
    pub failed: bool,
    pub restricted: bool,
    pub pending: Option<(Ticket, u64)>,
    pub proposed: Option<(Ticket, u64)>,
    pub committed: u64,
    pub applied: u64,
    active: usize,
    grant: Option<Ticket>,
    cutting: bool,
    ordered: bool,
    campaigning: bool,
    rounds: usize,
    changing: Option<u64>,
}
#[derive(Clone, Debug)]
pub enum RoundKind {
    Admission,
    Internal,
    Publication(u64),
}
#[derive(Clone, Debug)]
pub enum Event {
    Round(Ticket, RoundKind),
    Settled,
    Change(Ticket),
    Member(Ticket, u64),
    Changed(Ticket, u64),
    Campaign,
    EndCampaign,
    Order,
    Ordered,
    Follow,
    Recover(u64, u64, Option<(Ticket, u64)>),
    Observe(Term, Option<ReplicaId>),
    StepDown(Ticket),
    Restrict(bool, bool),
    Fence(String),
    Fail,
    Drain(Ticket),
    Establish(Ticket),
    Barrier(Ticket),
    Route(Term),
    Install(Term),
    Confirm(Term),
    Publish(Ticket),
    Control(Term),
    Complete,
    Cut,
    Release,
    Append(Ticket, u64),
    Quorum(Ticket, u64),
    Delay(Ticket, u64),
    Resend(Ticket, u64),
    Applied(u64),
    Truncated(u64),
}

impl State {
    pub(crate) fn replicating(&self) -> bool {
        self.ordered || self.active != 0
    }
    pub fn open(&self) -> Result<()> {
        if self.failed {
            return Err(Error::outcome_unknown("lane requires reopen"));
        }
        if let Some(reason) = &self.disk {
            return Err(Error::conflict(reason.clone()));
        }
        Ok(())
    }
    pub fn writable(&self) -> Result<Ticket> {
        self.open()?;
        if !matches!(self.role, Role::Standalone | Role::Leading)
            || self.pending.is_some()
            || self.cutting
        {
            return Err(Error::conflict("lane is not accepting proposals; retry"));
        }
        Ok(self.ticket)
    }
    fn close(&mut self) {
        if self.role == Role::Standalone {
            self.ticket.generation += 1
        } else {
            self.follow()
        }
    }
    fn follow(&mut self) {
        self.ticket.generation += 1;
        self.changing = None;
        self.role = Role::Follower;
        self.confirmed = Term::ZERO;
    }
    pub fn transition(&mut self, event: Event) -> Result<()> {
        use Event::*;
        match event {
            Round(t, kind)
                if self.ticket == t
                    && match kind {
                        RoundKind::Publication(n) => {
                            self.grant == Some(t)
                                && self.proposed == Some((t, n))
                                && self.pending.is_none()
                                && matches!(self.role, Role::Leading | Role::Draining)
                        }
                        _ => {
                            (matches!(kind, RoundKind::Internal)
                                || (self.changing.is_none() && self.pending.is_none()))
                                && matches!(
                                    self.role,
                                    Role::Leading | Role::Establishing | Role::Elected
                                )
                        }
                    } =>
            {
                self.open()?;
                self.rounds += 1
            }
            Settled if self.rounds > 0 => self.rounds -= 1,
            Change(t) if self.writable()? == t && self.changing.is_none() => {
                self.changing = Some(0)
            }
            Member(t, n) if self.ticket == t && self.changing == Some(0) => self.changing = Some(n),
            Changed(t, n) if self.ticket == t && self.changing == Some(n) => self.changing = None,
            Campaign if !self.campaigning => self.campaigning = true,
            EndCampaign => self.campaigning = false,
            // An outstanding proposal owns the slot through projection. Only
            // a delayed batch needs to reacquire it, with new grants blocked.
            Order if !self.ordered && (self.proposed.is_none() || self.pending.is_some()) => {
                self.ordered = true
            }
            Ordered => self.ordered = false,
            Recover(applied, committed, tail)
                if self.role == Role::Follower
                    && self.proposed.is_none()
                    && committed >= self.committed
                    && applied >= self.applied
                    && applied <= committed =>
            {
                self.committed = committed;
                self.applied = applied;
                self.proposed = tail;
            }
            Follow => {
                if self.role != Role::Follower {
                    self.follow()
                }
            }
            Observe(term, vote) if term >= self.ticket.term && !self.failed => {
                if term > self.ticket.term {
                    self.follow();
                    self.ticket.term = term;
                    self.vote = None;
                }
                if let Some(candidate) = vote {
                    if self.vote.is_some_and(|v| v != candidate) {
                        return Err(Error::conflict("vote already cast"));
                    }
                    self.vote = vote;
                }
            }
            StepDown(t) if t == self.ticket => self.follow(),
            Restrict(hold, out) => {
                self.restricted = hold || out;
                if out && self.role != Role::Follower {
                    self.follow()
                }
            }
            Fence(reason) if self.disk.is_none() => {
                self.disk = Some(reason);
                let leading = self.role == Role::Leading;
                self.close();
                if leading {
                    self.role = Role::Withdrawn
                }
            }
            Fail if !self.failed => {
                self.failed = true;
                self.close()
            }
            Drain(t)
                if self.ticket == t
                    && matches!(self.role, Role::Leading | Role::Elected | Role::Draining) =>
            {
                self.role = Role::Draining
            }
            Establish(t)
                if !self.replicating()
                    && self.role == Role::Follower
                    && t == self.ticket
                    && !self.restricted =>
            {
                self.open()?;
                self.role = Role::Establishing;
            }
            Barrier(t)
                if t == self.ticket
                    && self.role == Role::Establishing
                    && !self.restricted
                    && self.proposed.is_none() =>
            {
                self.open()?;
                self.role = Role::Elected;
            }
            Route(term)
                if term > self.ticket.term
                    && !self.restricted
                    && !self.replicating()
                    && self.proposed.is_none() =>
            {
                self.open()?;
                self.follow();
                self.ticket.term = term;
                self.vote = None;
                self.role = Role::Leading;
            }
            Install(term)
                if self.role == Role::Elected && self.ticket.term == term && !self.restricted =>
            {
                self.open()?;
                self.role = Role::Leading;
            }
            Confirm(term) if term == Term::ZERO || term == self.ticket.term => {
                self.confirmed = term
            }
            Publish(t) if self.writable()? == t => {
                self.grant = Some(t);
                self.active += 1
            }
            Control(term)
                if self.ticket.term == term
                    && !self.cutting
                    && matches!(self.role, Role::Establishing | Role::Leading) =>
            {
                self.open()?;
                self.active += 1;
            }
            Complete if self.active > 0 => {
                self.active -= 1;
                if self.active == 0 {
                    self.grant = None
                }
            }
            Cut if self.active == 0 && !self.cutting && self.pending.is_none() => {
                self.cutting = true
            }
            Release => self.cutting = false,
            Append(t, n)
                if self.proposed.is_none() && n > self.committed && self.grant == Some(t) =>
            {
                self.proposed = Some((t, n))
            }
            Quorum(t, n) if self.proposed == Some((t, n)) => self.committed = n,
            Delay(t, n) if self.proposed == Some((t, n)) && self.pending.is_none() => {
                self.pending = Some((t, n))
            }
            Resend(t, n)
                if self.pending == Some((t, n))
                    && self.ticket == t
                    && self.role == Role::Leading =>
            {
                self.open()?
            }
            Applied(n) if n > self.applied => {
                self.applied = n;
                self.committed = self.committed.max(n);
                if self.proposed.is_some_and(|(_, order)| order <= n) {
                    self.proposed = None;
                    self.pending = None;
                }
            }
            Truncated(n)
                if n >= self.committed && self.proposed.is_some_and(|(_, order)| order > n) =>
            {
                self.pending = None;
                self.proposed = None;
            }

            _ => return Err(Error::conflict("lane authority changed; retry")),
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Lane(Mutex<Inner>, parking_lot::Condvar);
#[derive(Default)]
struct Inner {
    state: State,
    coordinator: Option<Arc<QuorumCoordinator>>,
    barrier: Option<ReplicatedBatch>,
    delayed: Option<Arc<ReplicatedBatch>>,
    membership: Option<(ReplicatedBatch, Configuration)>,
}
impl Lane {
    pub(crate) fn drain(&self, deadline: std::time::Instant, change: bool) -> Result<()> {
        let mut lane = self.0.lock();
        while lane.state.rounds != 0 || (!change && lane.state.changing == Some(0)) {
            if self.1.wait_until(&mut lane, deadline).timed_out() {
                return Err(if change {
                    Error::conflict("membership drain timed out; retry")
                } else {
                    Error::ResourceExhausted(
                        "planned step-down timed out waiting for in-flight batches".into(),
                    )
                });
            }
        }
        Ok(())
    }

    pub(crate) fn wait_campaign(&self, term: Term, until: std::time::Instant) -> Result<()> {
        let mut lane = self.0.lock();
        while lane.state.ticket.term <= term {
            if self.1.wait_until(&mut lane, until).timed_out() {
                return Ok(());
            }
        }
        Err(Error::conflict("campaign term advanced"))
    }

    pub fn campaign(self: &Arc<Self>, wait: bool) -> Option<impl Drop + use<>> {
        let mut lane = self.0.lock();
        while lane.state.transition(Event::Campaign).is_err() {
            if !wait {
                return None;
            }
            self.1.wait(&mut lane)
        }
        Some(Reservation(self.clone(), Event::EndCampaign))
    }
    pub(crate) fn order(self: Arc<Self>) -> Result<impl Drop> {
        let mut lane = self.0.lock();
        while lane.state.ordered {
            self.1.wait(&mut lane)
        }
        lane.state.transition(Event::Order)?;
        drop(lane);
        Ok(Reservation(self, Event::Ordered))
    }
    pub fn snapshot(&self) -> State {
        self.0.lock().state.clone()
    }
    pub fn send(&self, event: Event) -> Result<()> {
        let mut lane = self.0.lock();
        lane.state.transition(event)?;
        self.1.notify_all();
        if lane.state.changing.is_none() {
            lane.membership = None
        }
        if lane.state.pending.is_none() {
            lane.delayed = None;
        }
        if matches!(lane.state.role, Role::Follower | Role::Withdrawn) {
            lane.barrier = None;
            let old = lane.coordinator.take();
            drop(lane);
            if let Some(c) = old
                && c.owns(self)
            {
                c.close_queues()
            }
        }
        Ok(())
    }
    pub(crate) fn elected(&self) -> Option<Arc<QuorumCoordinator>> {
        self.0.lock().coordinator.clone()
    }
    pub fn coordinator(&self) -> Option<Arc<QuorumCoordinator>> {
        let lane = self.0.lock();
        (lane.state.role == Role::Leading)
            .then(|| lane.coordinator.clone())
            .flatten()
    }
    pub(crate) fn establish(
        &self,
        coord: Arc<QuorumCoordinator>,
        ticket: Ticket,
    ) -> Result<Ticket> {
        let mut lane = self.0.lock();
        lane.state.transition(Event::Establish(ticket))?;
        lane.coordinator = Some(coord);
        Ok(lane.state.ticket)
    }
    pub(crate) fn retain(&self, t: Ticket, batch: ReplicatedBatch) {
        let mut lane = self.0.lock();
        if lane.state.ticket == t && lane.state.role == Role::Establishing {
            lane.barrier = Some(batch)
        }
    }
    pub(crate) fn resume(&self) -> Option<(Arc<QuorumCoordinator>, ReplicatedBatch, Ticket)> {
        let mut lane = self.0.lock();
        Some((
            lane.coordinator.clone()?,
            lane.barrier.take()?,
            lane.state.ticket,
        ))
    }
    pub(crate) fn member(
        &self,
        t: Ticket,
        batch: ReplicatedBatch,
        voters: Configuration,
    ) -> Result<()> {
        let mut lane = self.0.lock();
        lane.state
            .transition(Event::Member(t, batch.last_order()))?;
        lane.membership = Some((batch, voters));
        Ok(())
    }
    pub(crate) fn membership(&self, t: Ticket) -> Option<(ReplicatedBatch, Configuration)> {
        let lane = self.0.lock();
        (lane.state.ticket == t)
            .then(|| lane.membership.clone())
            .flatten()
    }
    pub(crate) fn delay(&self, t: Ticket, batch: Arc<ReplicatedBatch>) -> Result<()> {
        let mut lane = self.0.lock();
        lane.state.transition(Event::Delay(t, batch.last_order()))?;
        lane.delayed = Some(batch);
        Ok(())
    }
    pub(crate) fn wait_retry(&self, t: Ticket, n: u64, until: std::time::Instant) -> Result<()> {
        let mut lane = self.0.lock();
        loop {
            lane.state.transition(Event::Resend(t, n))?;
            if self.1.wait_until(&mut lane, until).timed_out() {
                return lane.state.transition(Event::Resend(t, n));
            }
        }
    }
    pub(crate) fn resend(&self) -> Option<Arc<ReplicatedBatch>> {
        let mut lane = self.0.lock();
        let (t, n) = lane.state.pending?;
        lane.state.transition(Event::Resend(t, n)).ok()?;
        lane.delayed.clone()
    }
    pub fn install(&self, c: Arc<QuorumCoordinator>, shard: u32) -> Result<()> {
        // Routed shards share the root's elected log and its projected barrier.
        let routed = shard != 0 && !c.owns(self) && c.installed();
        let mut lane = self.0.lock();
        if routed {
            lane.state.transition(Event::Route(c.term()))?;
            lane.coordinator = Some(c);
            return Ok(());
        }
        if lane
            .coordinator
            .as_ref()
            .is_none_or(|held| !Arc::ptr_eq(held, &c))
        {
            return Err(Error::conflict("elected coordinator changed"));
        }
        lane.state.transition(Event::Install(c.term()))
    }
    pub fn reserve(self: &Arc<Self>, event: Event) -> Result<impl Drop + use<>> {
        let end = match event {
            Event::Cut => Event::Release,
            Event::Publish(_) | Event::Control(_) => Event::Complete,
            Event::Round(..) => Event::Settled,
            Event::Change(t) => Event::Changed(t, 0),
            _ => return Err(Error::conflict("invalid reservation")),
        };
        self.send(event)?;
        Ok(Reservation(self.clone(), end))
    }
}
struct Reservation(Arc<Lane>, Event);
impl Drop for Reservation {
    fn drop(&mut self) {
        let _ = self.0.send(self.1.clone());
    }
}
