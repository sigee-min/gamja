//! Lease expiration, recovery grace-window retirement, and in-flight WRITE client pinning.

use super::{
    ServingLifecycle, State, WritePins,
    persistence::{ExpiredClient, Persistence},
};
use crate::{filesystem::FileSystem, wire::*};
use std::{collections::BTreeSet, time::Instant};

/// Maximum expired clients reaped in a single lock acquisition on the hot path.
const MAX_EXPIRY_BATCH: usize = 64;

/// Deferred persistence work produced by in-memory lease reaping so disk/table I/O
/// never runs while holding the export-wide `State` mutex.
pub(crate) struct PendingExpiryPersist {
    persistence: Persistence,
    removed_clients: Vec<ExpiredClient>,
}

impl PendingExpiryPersist {
    pub(crate) fn persist(self) -> Result<()> {
        self.persistence
            .remove_expired_clients(&self.removed_clients)
    }

    #[cfg(test)]
    pub(crate) fn removed_count(&self) -> usize {
        self.removed_clients.len()
    }
}

impl State {
    pub(super) fn index_client_deadline(&mut self, id: u64, touched: Instant) {
        if let Some(prev) = self.client_deadlines.remove(&id) {
            self.lease_index.remove(&(prev, id));
        }
        if let Some(deadline) = touched.checked_add(self.lease) {
            self.lease_index.insert((deadline, id));
            self.client_deadlines.insert(id, deadline);
        }
    }

    pub(super) fn remove_client_deadline(&mut self, id: u64) {
        if let Some(prev) = self.client_deadlines.remove(&id) {
            self.lease_index.remove(&(prev, id));
        }
    }

    fn rebuild_lease_index(&mut self) {
        self.lease_index.clear();
        self.client_deadlines.clear();
        for (&id, client) in &self.clients {
            if let Some(deadline) = client.touched.checked_add(self.lease) {
                self.lease_index.insert((deadline, id));
                self.client_deadlines.insert(id, deadline);
            }
        }
    }

    pub(super) fn close_client_opens(&mut self, client: u64, fs: &dyn FileSystem) -> Result<()> {
        let tokens: Vec<_> = self
            .opens
            .iter()
            .filter(|(_, open)| open.owner.client == client)
            .map(|(token, _)| *token)
            .collect();
        for token in tokens {
            if let Some(open) = self.opens.remove(&token) {
                fs.close(open.inode)?;
            }
        }
        Ok(())
    }

    /// Reap expired clients and retired grace-window recovery identities in memory without
    /// performing synchronous persistence under the `State` lock.
    pub(crate) fn reap_expired_in_memory(
        &mut self,
        fs: &dyn FileSystem,
    ) -> Result<Option<PendingExpiryPersist>> {
        if !self.expiry_due(Instant::now()) {
            return Ok(None);
        }
        self.reap_expired_in_memory_with_limit(fs, MAX_EXPIRY_BATCH)
    }

    fn reap_expired_in_memory_with_limit(
        &mut self,
        fs: &dyn FileSystem,
        max_batch: usize,
    ) -> Result<Option<PendingExpiryPersist>> {
        self.next_expiry = None;
        #[cfg(test)]
        {
            self.expiry_scans += 1;
        }
        let started = Instant::now();
        if self.clients.len() != self.client_deadlines.len() {
            self.rebuild_lease_index();
        }

        let mut dead = Vec::new();
        let mut stale_entries = Vec::new();
        let mut more_due = false;
        for &(deadline, id) in &self.lease_index {
            if deadline > started {
                break;
            }
            let Some(client) = self.clients.get(&id) else {
                stale_entries.push((deadline, id));
                continue;
            };
            if self.io_clients.contains_key(&id) {
                continue;
            }
            // Authoritative timestamp check (handles direct test mutations of `client.touched`).
            if client.touched.elapsed() < self.lease {
                stale_entries.push((deadline, id));
                continue;
            }
            if dead.len() >= max_batch {
                more_due = true;
                break;
            }
            dead.push(id);
        }
        for (deadline, id) in stale_entries {
            self.lease_index.remove(&(deadline, id));
            self.client_deadlines.remove(&id);
            if let Some(client) = self.clients.get(&id) {
                let touched = client.touched;
                self.index_client_deadline(id, touched);
            }
        }
        // Fallback check if any test mutated `client.touched` backwards without touching `lease_index`.
        if dead.is_empty() && max_batch == usize::MAX {
            for (&id, c) in &self.clients {
                if !self.io_clients.contains_key(&id) && c.touched.elapsed() >= self.lease {
                    dead.push(id);
                }
            }
        }

        let mut removed_clients = Vec::new();
        for client_id in dead {
            self.close_client_opens(client_id, fs)?;
            self.locks.retain(|_, l| l.owner.client != client_id);
            self.owners.retain(|k, _| k.client != client_id);
            self.remove_client_deadline(client_id);
            if let Some(client) = self.clients.remove(&client_id) {
                let was_confirmed = self.confirmed.remove(&client.identity);
                let was_recovery = self.recovery.remove(&client.identity);
                self.recovery_incarnations.remove(&client.identity);
                if was_confirmed || was_recovery {
                    removed_clients.push(ExpiredClient {
                        identity: client.identity,
                        incarnation: client_id,
                    });
                }
            }
        }
        if !self.grace() && !self.recovery.is_empty() {
            for id in std::mem::take(&mut self.recovery) {
                let incarnation = self
                    .recovery_incarnations
                    .remove(&id)
                    .ok_or(NfsError(SERVERFAULT))?;
                if !self.confirmed.contains(&id) {
                    removed_clients.push(ExpiredClient {
                        identity: id,
                        incarnation,
                    });
                }
            }
        }

        let active: BTreeSet<_> = self
            .opens
            .values()
            .map(|open| &open.owner)
            .chain(self.locks.values().map(|lock| &lock.owner))
            .collect();
        self.owners
            .retain(|key, owner| active.contains(key) || owner.touched.elapsed() < self.lease);

        let mut next = if more_due {
            Some(started)
        } else {
            started.checked_add(self.lease)
        };
        if !more_due {
            for &(deadline, id) in &self.lease_index {
                if self.io_clients.contains_key(&id) {
                    continue;
                }
                next = next.map(|cur| cur.min(deadline));
                break;
            }
            for (key, owner) in &self.owners {
                if !active.contains(key) {
                    next = next
                        .zip(owner.touched.checked_add(self.lease))
                        .map(|(a, b)| a.min(b));
                }
            }
            if !self.recovery.is_empty() {
                next = next.map(|time| time.min(self.grace_until));
            }
        }
        self.next_expiry = next;

        if removed_clients.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PendingExpiryPersist {
                persistence: self.persistence.clone(),
                removed_clients,
            }))
        }
    }

    pub fn expire(&mut self, fs: &dyn FileSystem) -> Result<()> {
        // Public callers may mutate the public state maps, so this entry always scans
        // and synchronously persists any removed client identities via per-client deletes.
        let pending = self.reap_expired_in_memory_with_limit(fs, usize::MAX)?;
        if let Some(pending) = pending
            && let Err(err) = pending.persist()
        {
            self.mark_fenced();
            return Err(err);
        }
        Ok(())
    }

    /// Server-owned state uses monotonic touches and invalidates topology changes in sequence().
    #[cfg(test)]
    pub(crate) fn expire_if_due(&mut self, fs: &dyn FileSystem) -> Result<()> {
        if self.expiry_due(Instant::now()) {
            self.expire(fs)
        } else {
            Ok(())
        }
    }

    pub(super) fn expiry_due(&self, now: Instant) -> bool {
        self.next_expiry.is_none_or(|deadline| now >= deadline)
    }

    #[cfg(test)]
    pub(crate) fn io_pin_count(&self) -> usize {
        self.io_clients.values().map(|&count| count as usize).sum()
    }

    pub(crate) fn pin_write_clients(
        &mut self,
        ids: impl Iterator<Item = StateId>,
    ) -> Option<WritePins> {
        let mut pins = WritePins::new();
        for id in ids {
            if id.anonymous() {
                return None;
            }
            let token = self.state_token(id).ok()?;
            let token = self.locks.get(&token).map_or(token, |lock| lock.open_token);
            let open = self.opens.get(&token)?;
            let client = open.owner.client;
            if client == 0
                || !open.confirmed
                || !self.clients.get(&client).is_some_and(|c| c.confirmed)
            {
                return None;
            }
            if pins.push_unique(client)
                && self
                    .io_clients
                    .get(&client)
                    .is_some_and(|&count| count == u32::MAX)
            {
                return None;
            }
        }
        if pins.is_empty() {
            return None;
        }
        for client in pins.iter() {
            *self.io_clients.entry(client).or_insert(0) += 1;
        }
        Some(pins)
    }

    pub(crate) fn unpin_write_clients(&mut self, pins: WritePins, failed: bool) {
        for id in pins.iter() {
            let removed = match self.io_clients.entry(id) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    if *entry.get() <= 1 {
                        entry.remove();
                        true
                    } else {
                        *entry.get_mut() -= 1;
                        false
                    }
                }
                std::collections::hash_map::Entry::Vacant(_) => false,
            };
            if removed && let Some(client) = self.clients.get(&id) {
                self.next_expiry = self
                    .next_expiry
                    .zip(client.touched.checked_add(self.lease))
                    .map(|(hint, deadline)| hint.min(deadline));
            }
        }
        if failed {
            self.lifecycle = ServingLifecycle::Fenced;
        }
    }
}
