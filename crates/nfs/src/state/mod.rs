//! Bounded lease state and durable restart identities. No inode/path catalog is cached here.
mod client;
mod control;
mod lease;
mod locks;
pub mod persistence;
mod types;

use crate::wire::*;
use contracts::table::PlatformTableClient;
use control::{Control, random, validate_limits};
pub(crate) use lease::PendingExpiryPersist;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::{Duration, Instant},
};
pub use types::{
    Cached, Client, Denied, Lock, LockRange, Open, Owner, OwnerKey, range, write_lock,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServingLifecycle {
    Active,
    Fenced,
}

pub struct State {
    pub secret: [u8; 32],
    pub epoch: u32,
    pub verifier: [u8; 8],
    pub clients: BTreeMap<u64, Client>,
    pub owners: BTreeMap<OwnerKey, Owner>,
    pub opens: BTreeMap<u64, Open>,
    pub locks: BTreeMap<u64, Lock>,
    pub max_clients: usize,
    pub max_states: usize,
    pub lease: Duration,
    recovery: BTreeSet<[u8; 32]>,
    recovery_incarnations: persistence::ClientIncarnations,
    confirmed: BTreeSet<[u8; 32]>,
    grace_until: Instant,
    // Advisory only: timestamps remain authoritative and this hint is never persisted.
    next_expiry: Option<Instant>,
    // Indexed `(expiry_deadline, client_id)` queue for O(K log N) lease expiration.
    lease_index: BTreeSet<(Instant, u64)>,
    client_deadlines: HashMap<u64, Instant>,
    // Refcounted confirmed client pins across all WRITE operations in flight.
    io_clients: HashMap<u64, u32>,
    next_client: u32,
    next_token: u64,
    persistence: persistence::Persistence,
    export: [u8; 16],
    owner_instance: [u8; 16],
    lifecycle: ServingLifecycle,
}

impl State {
    pub fn load_tables(
        tables: PlatformTableClient,
        export: [u8; 16],
        max_clients: usize,
        max_states: usize,
        lease: Duration,
    ) -> Result<Self> {
        Self::boot(
            persistence::Persistence::native(tables, export),
            export,
            max_clients,
            max_states,
            lease,
        )
    }

    fn boot(
        persistence: persistence::Persistence,
        export: [u8; 16],
        max_clients: usize,
        max_states: usize,
        lease: Duration,
    ) -> Result<Self> {
        validate_limits(max_clients, max_states, lease)?;
        let loaded = persistence.load_control()?;
        let (record, recovery_incarnations) = match loaded {
            Some((bytes, incs)) => (Some(Control::decode(&bytes, export)?), incs),
            None => (None, HashMap::new()),
        };
        let (secret, epoch, recovery) = if let Some(record) = record {
            (
                record.secret,
                record.epoch.checked_add(1).ok_or(NfsError(RESOURCE))?,
                record.identities,
            )
        } else {
            (random()?, 1, BTreeSet::new())
        };
        let mut verifier = [0; 8];
        verifier[..4].copy_from_slice(&epoch.to_be_bytes());
        verifier[4..].copy_from_slice(&blake3::hash(&secret).as_bytes()[..4]);
        let grace_until = Instant::now()
            + if recovery.is_empty() {
                Duration::ZERO
            } else {
                lease
            };
        let mut state = Self {
            secret,
            epoch,
            verifier,
            clients: BTreeMap::new(),
            owners: BTreeMap::new(),
            opens: BTreeMap::new(),
            locks: BTreeMap::new(),
            max_clients,
            max_states,
            lease,
            recovery,
            recovery_incarnations,
            confirmed: BTreeSet::new(),
            grace_until,
            next_expiry: None,
            lease_index: BTreeSet::new(),
            client_deadlines: HashMap::new(),
            io_clients: HashMap::new(),
            next_client: 1,
            next_token: 1,
            persistence,
            export,
            owner_instance: random()?,
            lifecycle: ServingLifecycle::Active,
        };
        state.persist()?;
        Ok(state)
    }

    fn control(&self) -> Control {
        Control {
            export: self.export,
            secret: self.secret,
            epoch: self.epoch,
            sequence: 0,
            owner: self.owner_instance,
            identities: self.recovery.union(&self.confirmed).copied().collect(),
        }
    }

    fn persist(&mut self) -> Result<()> {
        let result = self.persistence.replace_control(&self.control().encode()?);
        if result.is_err() && matches!(self.lifecycle, ServingLifecycle::Active) {
            self.lifecycle = ServingLifecycle::Fenced;
        }
        result
    }

    pub(crate) fn mark_fenced(&mut self) {
        if matches!(self.lifecycle, ServingLifecycle::Active) {
            self.lifecycle = ServingLifecycle::Fenced;
        }
        self.next_expiry = None;
    }

    pub(crate) fn ensure_serving(&self) -> Result<()> {
        match self.lifecycle {
            ServingLifecycle::Active => Ok(()),
            ServingLifecycle::Fenced => Err(NfsError(IO)),
        }
    }

    pub fn grace(&self) -> bool {
        Instant::now() < self.grace_until
    }

    pub fn reclaim_allowed(&self, client: u64) -> bool {
        self.clients
            .get(&client)
            .is_some_and(|c| self.recovery.contains(&c.identity))
    }
}
