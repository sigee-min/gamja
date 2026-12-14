//! Single `control.epoch` change signal for the replicated container catalog (#893).
//!
//! Every durable catalog write goes through [`super::kv_store::CatalogKv::commit`], which bumps
//! `control.epoch` in the same atomic batch. A replica's cached `epoch` therefore means "`active`
//! reflects every record as of this epoch", and a stale epoch (or a promotion since `active` was
//! built in Follower mode, which skips `creating` records) triggers exactly one rebuild.

use super::{
    Catalog, RecoveryPass,
    active::{ActiveSet, ControlRecord, decode},
    kv_store,
};
use model::Result;
use std::sync::{Arc, atomic::Ordering};

impl Catalog {
    pub(in crate::catalog) fn reload_active_containers(&self, is_follower: bool) -> Result<()> {
        let mut next = ActiveSet::default();
        for pass in [RecoveryPass::Active, RecoveryPass::Creating] {
            let mut after = None;
            loop {
                let (keys, next_cursor) = self.records.list("active/", after.as_deref(), 128)?;
                for key in keys {
                    self.recover_container_entry(&mut next, &key, pass, is_follower)?;
                }
                after = next_cursor;
                if after.is_none() {
                    break;
                }
            }
        }
        let _guard = self.active_write.lock();
        self.active.store(Arc::new(next));
        self.loaded_as_follower
            .store(is_follower, Ordering::Release);
        Ok(())
    }

    /// `Some(epoch)` when `active` no longer reflects the durable catalog: the `control.epoch`
    /// moved, or this replica was promoted since `active` was built in Follower mode.
    pub(in crate::catalog) fn stale_control_epoch(&self) -> Result<Option<u64>> {
        let Some(raw) = self.records.load(kv_store::CONTROL_KEY)? else {
            return Ok(None);
        };
        let control: ControlRecord = decode(&raw)?;
        let promoted =
            self.loaded_as_follower.load(Ordering::Acquire) && !self.pool.runtime().is_follower();
        Ok(
            (promoted || control.epoch != self.epoch.load(Ordering::Acquire))
                .then_some(control.epoch),
        )
    }

    /// Record that this replica's own `commit` is reflected in `active`. Advances the cached
    /// epoch only from `committed.epoch - 1`, so an unobserved concurrent change still reloads.
    pub(in crate::catalog) fn observe_commit(&self, committed: &ControlRecord) {
        let _ = self.epoch.compare_exchange(
            committed.epoch.saturating_sub(1),
            committed.epoch,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    // A follower can have a positive hit for an incarnation fenced by
    // replicated catalog changes. Refresh on hits through promotion too.
    pub(super) fn refresh_replica(&self) -> Result<()> {
        if self.loaded_as_follower.load(Ordering::Acquire) || self.pool.runtime().is_follower() {
            self.refresh_from_store_if_stale()?;
        }
        Ok(())
    }

    pub(in crate::catalog) fn refresh_from_store_if_stale(&self) -> Result<()> {
        if self.stale_control_epoch()?.is_none() {
            return Ok(());
        }
        let _mutation = self.mutation.lock();
        self.refresh_from_store_locked()
    }

    /// Rebuild `active` when stale and cache the epoch read *before* listing, so any record
    /// committed during the rebuild leaves the cache stale and is picked up next time.
    pub(in crate::catalog) fn refresh_from_store_locked(&self) -> Result<()> {
        let Some(epoch) = self.stale_control_epoch()? else {
            return Ok(());
        };
        self.reload_active_containers(self.pool.runtime().is_follower())?;
        self.epoch.store(epoch, Ordering::Release);
        Ok(())
    }
}
