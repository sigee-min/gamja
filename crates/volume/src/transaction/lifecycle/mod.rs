use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::Path,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use super::{Kind, Permit, Store, fenced, lock_error, reserve_working};
use crate::{Error, Result};

impl Store {
    /// Trusted typed collector only, after a successful drain. Admission remains closed.
    pub fn collect_segments(
        &self,
        visit: impl FnOnce(
            &super::Snapshot,
            &mut dyn FnMut(crate::Address, usize) -> Result<()>,
        ) -> Result<()>,
    ) -> Result<crate::device::CollectionStats> {
        let _permit = self.admit_offline()?;
        let _working = reserve_working(&self.inner)?;
        self.inner.cache.clear();
        let mut group = self.inner.lock_group()?;
        self.inner.retire_published_reader();
        let result = catch_unwind(AssertUnwindSafe(|| {
            group.collect_segments(|reader, mark| {
                let source = super::Snapshot::from_reader(self.inner.clone(), reader.clone())?;
                visit(&source, mark)
            })
        }));
        self.inner.cache.clear();
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
        }
        match result {
            Ok(result) => {
                if let Ok(stats) = &result {
                    self.inner.clear_pending_free()?;
                    self.inner
                        .reclaim
                        .last_pending_free_segments
                        .store(stats.free_segments, Ordering::Relaxed);
                    self.inner.refresh_reserve_exhausted(&group);
                }
                result
            }
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        }
    }
    /// A bounded typed mark on an idle Store. A concurrent terminal drain is never reopened.
    /// A completed sweep is memoized at its published generation. A timed-out mark can be retried.
    pub fn try_collect_segments(
        &self,
        mark_time: Duration,
        visit: impl FnOnce(
            &super::Snapshot,
            &mut dyn FnMut(crate::Address, usize) -> Result<()>,
            &dyn Fn() -> Result<()>,
        ) -> Result<()>,
    ) -> Result<Option<crate::device::CollectionStats>> {
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        let last = admission.last_capacity_sweep;
        if !admission.try_start_collection() {
            return Ok(None);
        }
        drop(admission);

        let _permit = Permit::new(self.inner.clone(), Kind::Collection);
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        let generation = group.generation();
        if last == Some(generation) {
            return Ok(None);
        }
        let deadline = Instant::now()
            .checked_add(mark_time)
            .ok_or(Error::InvalidArgument("mark deadline overflow".into()))?;
        let check = || {
            if Instant::now() >= deadline {
                Err(Error::ResourceExhausted(
                    "capacity collection mark timed out".into(),
                ))
            } else {
                Ok(())
            }
        };

        self.inner.retire_published_reader();
        self.inner.cache.clear();
        let attempt = catch_unwind(AssertUnwindSafe(|| {
            group.collect_segments_checked(
                |reader, mark| {
                    let source = super::Snapshot::from_reader(self.inner.clone(), reader.clone())?;
                    visit(&source, mark, &check)
                },
                &check,
            )
        }));
        match attempt {
            Ok(Ok(stats)) => {
                self.inner.clear_pending_free()?;
                self.inner
                    .reclaim
                    .last_pending_free_segments
                    .store(stats.free_segments, Ordering::Relaxed);
                let _ = self.inner.rebuild_filter_if_dirty_deletes(&group);
                self.inner.finish_online_commit(&group, Ok(()), None)?;
                drop(group);
                self.inner.lock_admission()?.last_capacity_sweep = Some(stats.generation);
                Ok(Some(stats))
            }
            Ok(Err(error @ Error::ResourceExhausted(_)))
                if !group.is_fenced() && group.generation() == generation =>
            {
                // Scratch writes never selected a new free bank. The original view is valid.
                self.inner.finish_online_commit(&group, Ok(()), None)?;
                Err(error)
            }
            Ok(Err(error)) => {
                self.inner.fenced.store(true, Ordering::Release);
                Err(error)
            }
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        }
    }

    /// Trusted geometry maintenance only, after a successful drain. Never reclaims/reuses pages.
    /// The owner ID and application root must remain unchanged; admission stays closed afterward.
    pub fn drained_maintenance<T>(
        &self,
        operation: impl FnOnce(&mut crate::device::Group) -> Result<T>,
    ) -> Result<T> {
        let _permit = self.admit_offline()?;
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        self.inner.retire_published_reader();
        let root = group.root();
        let id = group.id();
        let before = group.stats();
        let before_allocation: Vec<_> = before
            .devices
            .iter()
            .map(|d| (d.id, group.allocation_signature(d.id, true)))
            .collect();
        let outcome = catch_unwind(AssertUnwindSafe(|| operation(&mut group)));
        let result = match outcome {
            Ok(result) => result,
            Err(payload) => {
                self.inner.fenced.store(true, Ordering::Release);
                drop(group);
                resume_unwind(payload)
            }
        };
        if group.is_fenced() || group.id() != id || group.root() != root {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        let after = group.stats();
        let allocator_changed = before_allocation
            .iter()
            .any(|(id, signature)| *signature != group.allocation_signature(*id, true));
        let payload_changed = allocator_changed
            || before.devices.iter().any(|old| {
                after
                    .devices
                    .iter()
                    .find(|new| new.id == old.id)
                    .is_none_or(|new| {
                        new.uuid != old.uuid
                            || new.committed_tail != old.committed_tail
                            || new.capacity < old.capacity
                    })
            })
            || after.devices.iter().any(|new| {
                !before.devices.iter().any(|old| old.id == new.id)
                    && new.committed_tail != crate::format::DATA_START
            });
        if payload_changed {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(
                "geometry maintenance changed acknowledged payload identity/bounds"
                    .to_owned()
                    .into(),
            ));
        }
        let discarded = after.devices.iter().any(|device| {
            group.allocation_signature(device.id, false)
                != group.allocation_signature(device.id, true)
        });
        if group.rollback_uncommitted().is_err() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        self.inner.cache.clear();
        if discarded && result.is_ok() {
            return Err(Error::Conflict(
                "geometry maintenance cannot acknowledge uncommitted payloads"
                    .to_owned()
                    .into(),
            ));
        }
        result
    }

    pub fn join_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        self.drained_maintenance(|group| group.join_image(path, capacity))
    }
    pub fn join_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        self.drained_maintenance(|group| group.join_device(path))
    }
    pub fn grow_image(&self, id: u32, capacity: u64) -> Result<u64> {
        self.drained_maintenance(|group| group.grow_image(id, capacity))
    }
    pub fn grow_device(&self, id: u32) -> Result<u64> {
        self.drained_maintenance(|group| group.grow_device(id))
    }
    /// Publish/flush the same root. This never reclaims pages or authorizes device changes.
    pub fn checkpoint(&self) -> Result<u64> {
        let _permit = self.admit_cow_writer()?;
        self.flush_delta_overlay_under_writer(true)?;
        let mut group = self.inner.lock_group()?;
        let root = group.root();
        let result = group.commit(root);
        self.inner.finish_online_commit(&group, result, None)
    }

    /// Permanently stop new admission, then settle the WAL overlay and commit the Group. A timeout
    /// or settlement failure leaves admission closed and offline work refused until a retry succeeds.
    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("drain timeout overflow".into()))?;
        let mut admission = self.inner.lock_admission()?;
        admission.set_draining();
        self.inner.changed.notify_all();
        if let Some(node) = self.inner.journal.node_admission.get() {
            // Node waiters check their own owner's state while holding the node queue lock.
            drop(admission);
            node.notify_owner_waiters(&self.inner);
            admission = self.inner.lock_admission()?;
        }
        while !admission.is_idle() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ResourceExhausted(
                    "drain timed out waiting for Store activity; admission remains closed"
                        .to_owned()
                        .into(),
                ));
            }
            let waited = admission
                .wait_timeout(&self.inner.changed, remaining)
                .map_err(|_| {
                    self.inner.fenced.store(true, Ordering::Release);
                    lock_error()
                })?;
            admission = waited.0;
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        // Settlement owns the exclusive writer slot, so offline callbacks and concurrent drains
        // stay out until `drained` is published after the overlay apply and Group commit.
        admission.writers = 1;
        admission.drained = false;
        drop(admission);
        let permit = Permit::new(self.inner.clone(), Kind::Writer);
        let generation = self.settle_drain()?;
        self.inner.lock_admission()?.drained = true;
        drop(permit);
        Ok(generation)
    }

    fn settle_drain(&self) -> Result<u64> {
        self.inner.delta_overlay.shutdown_bg_flush();
        self.flush_delta_overlay_drained()?;
        let mut group = self.inner.lock_group()?;
        self.inner.retire_published_reader();
        let root = group.root();
        group.commit(root).inspect_err(|_| {
            self.inner.fenced.store(true, Ordering::Release);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits,
        device::{FaultAction, FaultInjection, Group},
    };

    #[test]
    fn capacity_sweep_deduplicates_handles_timeout_and_fences_on_io_error() -> Result<()> {
        // 1. Local sweep deduplicates at published generation, blocks sibling admission, and respects concurrent drain.
        {
            let directory = tempfile::tempdir()?;
            let store = Store::new(
                Group::create_image(directory.path().join("source.img"), 32 << 20)?,
                Limits::default(),
            )?;
            let other = Store::new(
                Group::create_image(directory.path().join("other.img"), 32 << 20)?,
                Limits::default(),
            )?;
            store.transaction(|tx| tx.put(b"key", b"acknowledged"))?;
            let view = store.snapshot()?;
            assert!(
                store
                    .try_collect_segments(Duration::from_secs(2), |_, _, _| unreachable!())?
                    .is_none()
            );
            drop(view);

            let sweep = store
                .try_collect_segments(Duration::from_secs(2), |_, _, _| {
                    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
                    other.transaction(|tx| tx.put(b"other", b"uninterrupted"))
                })?
                .unwrap();
            assert_eq!(store.generation()?, sweep.generation);
            assert!(
                store
                    .try_collect_segments(Duration::from_secs(2), |_, _, _| unreachable!())?
                    .is_none()
            );
            store.transaction(|tx| tx.put(b"new", b"value"))?;
            assert!(
                store
                    .try_collect_segments(Duration::from_secs(2), |_, _, _| {
                        assert!(matches!(
                            store.drain(Duration::ZERO),
                            Err(Error::ResourceExhausted(_))
                        ));
                        Ok(())
                    })?
                    .is_some()
            );
            assert!(store.is_draining());
            assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
        }

        // 2. Sweep timeout republishes cleanly, while scratch I/O failure fences and preserves prior commits.
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("fault.img");
        let store = Store::new(Group::create_image(&path, 32 << 20)?, Limits::default())?;
        store.transaction(|tx| tx.put(b"key", b"acknowledged"))?;
        let generation = store.generation()?;
        assert!(matches!(
            store.try_collect_segments(Duration::ZERO, |_, _, _| unreachable!()),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(store.generation()?, generation);
        assert_eq!(store.get(b"key")?.unwrap().as_ref(), b"acknowledged");

        let sweep = store
            .try_collect_segments(Duration::from_secs(5), |source, _, _| {
                assert_eq!(source.generation(), generation);
                Ok(())
            })?
            .expect("a fresh deadline retries the same generation");
        assert_eq!(store.generation()?, sweep.generation);
        assert!(
            store
                .try_collect_segments(Duration::from_secs(5), |_, _, _| unreachable!())?
                .is_none()
        );

        store.transaction(|tx| tx.put(b"new", b"value"))?;
        let mut writer = store.begin_write()?;
        writer.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        writer.abort()?;
        assert!(matches!(
            store.try_collect_segments(Duration::from_secs(2), |_, _, _| Ok(())),
            Err(Error::Io(_))
        ));
        assert!(store.is_fenced());
        drop(store);
        let reopened = Store::new(Group::open(&[path])?, Limits::default())?;
        assert_eq!(reopened.get(b"key")?.unwrap().as_ref(), b"acknowledged");
        assert_eq!(reopened.get(b"new")?.unwrap().as_ref(), b"value");
        Ok(())
    }
}
