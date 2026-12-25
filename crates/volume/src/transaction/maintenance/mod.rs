//! Trusted drain-only graph rewrites. Ordinary requests cannot obtain this capability.
use super::{Inner, Kind, Permit, Store, fenced, reserve_working};
use crate::{Error, Result, budget::Class, device::Group};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, atomic::Ordering},
};

pub struct Maintenance<'a> {
    group: &'a mut Group,
    inner: Arc<Inner>,
}
impl Maintenance<'_> {
    pub fn snapshot(&self) -> Result<super::Snapshot> {
        super::Snapshot::from_reader(self.inner.clone(), self.group.snapshot_reader()?)
    }
    /// Trusted collector access. All references outside tree pages must be traced by its schema.
    pub fn group(&mut self) -> &mut Group {
        self.group
    }
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.inner.reserve(bytes, Class::General)
    }
}
impl Store {
    /// Rejection text for every offline entry point invoked before drain settlement succeeded.
    pub const OFFLINE_REQUIRES_DRAIN: &'static str =
        "offline maintenance requires a completed Store drain";

    /// The single offline admission gate shared by maintenance, drained collection and
    /// geometry maintenance. It admits only after `drain` settled the WAL overlay and committed
    /// the Group, and holds the exclusive writer slot so no drain or callback can interleave.
    pub(in crate::transaction) fn admit_offline(&self) -> Result<Permit> {
        let mut admission = self.inner.lock_admission()?;
        if !admission.drained || !admission.is_idle() {
            return Err(Error::ResourceExhausted(
                Self::OFFLINE_REQUIRES_DRAIN.into(),
            ));
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        admission.writers = 1;
        drop(admission);
        Ok(Permit::new(self.inner.clone(), Kind::Writer))
    }

    pub fn maintenance<T>(
        &self,
        operation: impl FnOnce(&mut Maintenance<'_>) -> Result<T>,
    ) -> Result<T> {
        let _permit = self.admit_offline()?;
        let _working = reserve_working(&self.inner)?;
        self.inner.cache.clear();
        let mut group = self.inner.lock_group()?;
        self.inner.retire_published_reader();
        let id = group.id();
        group.maintenance_mode(true);
        let result = catch_unwind(AssertUnwindSafe(|| {
            operation(&mut Maintenance {
                group: &mut group,
                inner: self.inner.clone(),
            })
        }));
        group.maintenance_mode(false);
        self.inner.cache.clear();
        if group.is_fenced() || group.id() != id {
            self.inner.fenced.store(true, Ordering::Release);
            return match result {
                Err(payload) => {
                    drop(group);
                    resume_unwind(payload)
                }
                _ => Err(fenced()),
            };
        }
        if let Err(error) = group.rollback_uncommitted() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(error);
        }
        if let Ok(pending) = group.pending_free_segments() {
            self.inner
                .reclaim
                .last_pending_free_segments
                .store(pending, Ordering::Relaxed);
        }
        self.inner.refresh_reserve_exhausted(&group);
        match result {
            Ok(result) => result,
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        }
    }
}
