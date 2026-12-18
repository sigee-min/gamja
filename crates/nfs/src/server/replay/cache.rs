//! The bounded completed replay store and its separate new-execution domain.
use crate::replay_log::ReplayLog;
use bytes::Bytes;
#[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for NFS replay cache.
use std::{
    io,
    net::IpAddr,
    sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

pub(in crate::server) struct Cache {
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for NFS replay cache.
    completed: Mutex<ReplayLog>,
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for NFS replay cache.
    execution: RwLock<()>,
}

pub(in crate::server) struct Execution<'a, Guard> {
    cache: &'a Cache,
    _guard: Guard,
}

impl Cache {
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for NFS replay cache.
    pub fn new(completed: ReplayLog) -> Self {
        Self {
            completed: Mutex::new(completed),
            execution: RwLock::new(()),
        }
    }

    pub fn lookup(&self, peer: IpAddr, digest: [u8; 32]) -> io::Result<Option<Bytes>> {
        Ok(self
            .completed()?
            .entries()
            .iter()
            .find(|r| r.peer == peer && r.digest == digest)
            .map(|r| r.response.clone()))
    }

    pub fn contains(&self, peer: IpAddr, digests: &[[u8; 32]]) -> io::Result<bool> {
        Ok(self
            .completed()?
            .entries()
            .iter()
            .any(|r| r.peer == peer && digests.contains(&r.digest)))
    }

    pub fn exclusive(&self) -> io::Result<Execution<'_, RwLockWriteGuard<'_, ()>>> {
        Ok(Execution {
            cache: self,
            _guard: self.execution.write().map_err(|_| unavailable())?,
        })
    }

    /// The caller must protect its authenticated inode and replay identity against
    /// other shared executions before checking a miss and through remembering the reply.
    pub fn shared(&self) -> io::Result<Execution<'_, RwLockReadGuard<'_, ()>>> {
        Ok(Execution {
            cache: self,
            _guard: self.execution.read().map_err(|_| unavailable())?,
        })
    }

    pub fn snapshot<T>(&self, read: impl FnOnce(&ReplayLog) -> io::Result<T>) -> io::Result<T> {
        let current = self.completed()?;
        read(&current)
    }

    fn completed(&self) -> io::Result<MutexGuard<'_, ReplayLog>> {
        let completed = self.completed.lock().map_err(|_| unavailable())?;
        if self.execution.is_poisoned() {
            return Err(unavailable());
        }
        Ok(completed)
    }
}

impl<Guard> Execution<'_, Guard> {
    pub fn lookup(&self, peer: IpAddr, digest: [u8; 32]) -> io::Result<Option<Bytes>> {
        self.cache.lookup(peer, digest)
    }

    pub fn contains(&self, peer: IpAddr, digests: &[[u8; 32]]) -> io::Result<bool> {
        self.cache.contains(peer, digests)
    }

    pub fn remember(
        &self,
        peer: IpAddr,
        replies: impl IntoIterator<Item = ([u8; 32], Bytes)>,
    ) -> io::Result<()> {
        let mut completed = self.cache.completed()?;
        for (digest, response) in replies {
            completed.remember(peer, digest, response);
        }
        Ok(())
    }
}

fn unavailable() -> io::Error {
    io::Error::other("NFS replay cache poisoned")
}
