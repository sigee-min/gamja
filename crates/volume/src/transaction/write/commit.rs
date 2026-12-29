use super::super::read::CommittedPageReader;
use super::Transaction;
use crate::transaction::PageReserve;
use crate::{
    Address, Error, PAGE_BYTES, Result, Store,
    device::Group,
    fault::{WritePhase, must_fence},
    page::{PageRead, PageWrite},
    telemetry::Stage,
    tree::Mutation,
};
use std::{path::Path, sync::atomic::Ordering, time::Duration};

/// Definite rejection before durable approval or after rolling back local CoW.
/// `pages_needed` is the first rejected page count for local CoW and the
/// layout-independent upper bound for replicated approval.
#[derive(Debug)]
pub struct AppendedPageBudgetExceeded {
    pub pages_needed: usize,
    pub limit: usize,
}

impl std::fmt::Display for AppendedPageBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "raw write batch exceeds appended-page budget (checked {} pages against limit {})",
            self.pages_needed, self.limit
        )
    }
}

impl std::error::Error for AppendedPageBudgetExceeded {}

impl AppendedPageBudgetExceeded {
    pub fn from_error(error: &Error) -> Option<&Self> {
        match error {
            Error::Backend(cause) => cause.downcast_ref(),
            _ => None,
        }
    }

    pub fn into_resource_exhausted(error: Error) -> Error {
        if let Some(budget) = Self::from_error(&error) {
            Error::resource_exhausted(budget.to_string())
        } else {
            error
        }
    }
}

pub(super) fn count_append(
    current: &mut usize,
    bytes: usize,
    limit: usize,
    rejected: impl FnOnce() -> Error,
) -> Result<()> {
    let next = current
        .checked_add(bytes)
        .filter(|bytes| *bytes <= limit)
        .ok_or_else(rejected)?;
    *current = next;
    Ok(())
}

pub(super) struct Writer<'a> {
    pub group: &'a mut Group,
    pub committed: CommittedPageReader<'a>,
    pub appended: &'a mut usize,
    pub limit: usize,
}

impl Writer<'_> {
    /// Committed content, safe to read through the cache. A hole this write filled
    /// lies inside the committed bounds but holds uncommitted bytes.
    fn committed(&self, address: Address) -> Result<bool> {
        Ok(!self.group.pages.is_taken(address)
            && self.committed.reader.committed_page_candidate(address)?)
    }
}

impl PageRead for Writer<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if self.committed(address)? {
            self.committed.read_page(address)
        } else {
            // New pages can be read during root collapse/key comparison, but remain unACKed.
            self.group.read_page(address)
        }
    }

    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        if self.committed(address)? {
            self.committed.read_verified_page(address)
        } else {
            self.group.read_verified_page(address)
        }
    }
}

impl PageWrite for Writer<'_> {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        let pages_needed = *self.appended / PAGE_BYTES + 1;
        count_append(self.appended, PAGE_BYTES, self.limit, || {
            Error::backend(AppendedPageBudgetExceeded {
                pages_needed,
                limit: self.limit / PAGE_BYTES,
            })
        })?;
        self.group.append_page(page)
    }
}

impl Store {
    pub fn join_online_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.join_image(path, capacity))
    }

    pub fn join_online_blank_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        if self.inner.lock_group()?.member_at(path.as_ref())?.is_some() {
            return self
                .begin_write_wait(Duration::from_secs(2))?
                .geometry(|group| group.join_blank_device(path));
        }
        let device = Group::verify_blank_device(path.as_ref())?;
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.join_verified_device(device))
    }

    pub fn grow_online_device(&self, id: u32) -> Result<u64> {
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.grow_device(id))
    }

    pub fn grow_online_image(&self, id: u32, capacity: u64) -> Result<u64> {
        self.begin_write_wait(Duration::from_secs(2))?
            .geometry(|group| group.grow_image(id, capacity))
    }
}

impl<'a> Transaction<'a> {
    fn apply_mutations(&mut self, borrowed: Option<&[Mutation<'_>]>, limit: usize) -> Result<()> {
        let count = borrowed.map_or_else(|| self.overlay.len(), <[_]>::len);
        if count == 0 {
            return Ok(());
        }
        let _scratch = crate::transaction::reserve_batch_scratch(&self.inner.budget, count)?;
        let own;
        let mutations = match borrowed {
            Some(mutations) => mutations,
            None => {
                own = self.overlay.mutations();
                &own
            }
        };
        let committed = CommittedPageReader {
            reader: self.group.snapshot_reader()?,
            inner: self.inner,
        };
        let mut writer = Writer {
            group: &mut self.group,
            committed,
            appended: &mut self.appended_bytes,
            limit,
        };
        let updated = self
            .tree
            .apply_batch_retiring(&mut writer, mutations, &mut self.retired)?;
        self.dirty |= updated.root() != self.tree.root();
        self.tree = updated;
        Ok(())
    }

    /// Classify this write as data already accepted: a checkpoint or conversion of
    /// journal records must not be refused for the sake of later growth.
    pub(crate) fn mandatory(&mut self) {
        self.mandatory = true;
    }

    pub(in crate::transaction) fn use_reserve(&mut self, reserve: &'a mut PageReserve) {
        self.mandatory();
        self.reserve = Some(reserve);
    }

    /// Before publication: what the applied tree leaves writable still covers the
    /// claims and floors. Refusing here rolls every page back.
    fn admit_applied(&self) -> Result<()> {
        if self.mandatory || !self.dirty {
            return Ok(());
        }
        // Retired pages return only after later commits, so they do not count yet.
        let grows = self.appended_bytes / PAGE_BYTES > self.retired.len();
        self.inner.delta_overlay.claims.admit_commit(
            self.group.writable_pages()?,
            self.group.page_floors(),
            grows,
        )
    }
    pub fn commit(self) -> Result<u64> {
        self.commit_with_page_budget_error()
            .map_err(AppendedPageBudgetExceeded::into_resource_exhausted)
    }

    pub(super) fn commit_with_page_budget_error(self) -> Result<u64> {
        self.commit_batch(None)
    }

    pub(super) fn commit_with_replicated_page_budget(self) -> Result<u64> {
        self.commit_batch_with_page_budget(None, crate::budget::MAX_WRITE_BYTES)
    }

    pub(super) fn commit_writer_revocation(mut self) -> Result<u64> {
        if self.overlay.len() > 2
            || self.logical_bytes > crate::PAGE_BYTES
            || self.appended_bytes != 0
        {
            return Err(Error::InvalidArgument(
                "writer revocation requires bounded metadata edits".into(),
            ));
        }
        for mutation in self.overlay.mutations() {
            let Some(value) = mutation.value else {
                return Err(Error::InvalidArgument(
                    "writer revocation must replace existing metadata".into(),
                ));
            };
            if self
                .get_committed(mutation.key)?
                .is_none_or(|old| old.len() != value.len())
            {
                return Err(Error::InvalidArgument(
                    "writer revocation must replace existing metadata at the same size".into(),
                ));
            }
        }
        self.group.writer_revocation(true);
        self.commit()
    }

    /// Check a fresh writer's committed base and apply the reserved, sorted edits
    /// only when the check returns true. The caller holds a Store reservation that
    /// covers the borrowed input. A false result leaves the durable root alone.
    pub fn commit_sorted_if(
        mut self,
        mutations: &[Mutation<'_>],
        check: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<Option<crate::Value>>) -> Result<bool>,
    ) -> Result<u64> {
        if self.operations != 0 {
            return Err(Error::Conflict(
                "sorted commit requires a fresh writer".into(),
            ));
        }
        if !check(&mut |key| self.get(key))? {
            return self.commit();
        }
        let bytes = mutations
            .iter()
            .try_fold(self.logical_bytes, |sum, mutation| {
                sum.checked_add(mutation.key.len())
                    .and_then(|n| n.checked_add(mutation.value.map_or(0, <[u8]>::len)))
                    .ok_or_else(crate::budget::exhausted)
            })?;
        let cost = crate::budget::WriteCost {
            operations: self
                .operations
                .checked_add(mutations.len())
                .ok_or_else(crate::budget::exhausted)?,
            bytes,
        };
        cost.check(self.limits().write_limit())?;
        self.operations = cost.operations;
        self.logical_bytes = cost.bytes;
        self.commit_batch(Some(mutations))
            .map_err(AppendedPageBudgetExceeded::into_resource_exhausted)
    }

    pub(in crate::transaction) fn commit_overlay_batch(
        mut self,
        mutations: &[Mutation<'_>],
        epoch: Option<&'a super::super::delta_overlay::EpochClaim>,
    ) -> Result<u64> {
        self.epoch = epoch;
        // The overlay claimed these pages when it accepted the writes.
        self.mandatory();
        let bytes = mutations
            .iter()
            .try_fold(self.logical_bytes, |sum, mutation| {
                sum.checked_add(mutation.key.len())
                    .and_then(|n| n.checked_add(mutation.value.map_or(0, <[u8]>::len)))
                    .ok_or_else(crate::budget::exhausted)
            })?;
        self.operations = self
            .operations
            .checked_add(mutations.len())
            .ok_or_else(crate::budget::exhausted)?;
        self.logical_bytes = bytes;
        self.commit_batch(Some(mutations))
            .map_err(AppendedPageBudgetExceeded::into_resource_exhausted)
    }

    fn commit_batch(self, borrowed: Option<&[Mutation<'_>]>) -> Result<u64> {
        let limit = self.limits().max_write_bytes;
        self.commit_batch_with_page_budget(borrowed, limit)
    }

    fn commit_batch_with_page_budget(
        self,
        borrowed: Option<&[Mutation<'_>]>,
        limit: usize,
    ) -> Result<u64> {
        let started = std::time::Instant::now();
        let inner = self.inner;
        let bytes = self.logical_bytes as u64;
        let result = self.commit_measured(borrowed, limit);
        let elapsed = started.elapsed();
        inner
            .metrics
            .commit
            .observe(Stage::TransactionCommit, elapsed, result.is_err());
        inner.metrics.observe(
            true,
            if result.is_ok() { bytes } else { 0 },
            elapsed,
            result.is_err(),
        );
        result
    }
    fn commit_measured(mut self, borrowed: Option<&[Mutation<'_>]>, limit: usize) -> Result<u64> {
        if self.failed {
            self.rollback()?;
            return Err(Error::Conflict(
                "failed raw transaction cannot commit".into(),
            ));
        }
        let inner = self.inner;
        if let Err(error) = inner
            .metrics
            .commit
            .measure(Stage::OverlayApply, || {
                self.apply_mutations(borrowed, limit)
            })
            .and_then(|()| self.admit_applied())
        {
            // Applying mutations writes uncommitted tree pages; nothing is published
            // until `commit_app_data`, and the rollback below discards them.
            let fence = AppendedPageBudgetExceeded::from_error(&error).is_none()
                && must_fence(&error, WritePhase::Staged);
            let rollback = self.rollback();
            if fence {
                self.inner.fenced.store(true, Ordering::Release);
            }
            rollback?;
            return Err(error);
        }
        if !self.dirty {
            self.closed = true;
            self.commit_guards.disarm_all();
            return Ok(self.group.generation());
        }
        self.closed = true;
        let added = (self.appended_bytes / PAGE_BYTES) as u64;
        let retired = self.retired.len() as u64;
        let result = self.group.commit_app_data(self.tree.root());
        if let Ok(generation) = result {
            if let Some(epoch) = self.epoch
                && retired > added
            {
                self.inner
                    .delta_overlay
                    .claims
                    .retain_shrinkage(epoch, retired - added);
            }
            self.group
                .pages
                .retire(generation, std::mem::take(&mut self.retired));
        }
        let own_mutations;
        let mutations = match borrowed {
            Some(mutations) => mutations,
            None => {
                own_mutations = self.overlay.mutations();
                &own_mutations
            }
        };
        let committed =
            self.inner
                .finish_online_commit(&self.group, result, Some((self.tree, mutations)));
        // A concurrent reservation must see the new writable limit before
        // it can reuse the credit spent by this commit.
        if committed.is_ok()
            && let Some(reserve) = self.reserve.take()
        {
            reserve.spend();
        }
        if committed.is_ok()
            && let Some(epoch) = self.epoch
            && added > retired
        {
            self.inner
                .delta_overlay
                .claims
                .release_flushed(epoch, added - retired);
        }
        match &committed {
            Ok(_) => self.commit_guards.disarm_all(),
            Err(Error::OutcomeUnknown(_)) => self.commit_guards.retain_unresolved(),
            Err(_) => {}
        }
        committed
    }

    pub fn abort(mut self) -> Result<()> {
        self.rollback()
    }

    fn geometry<T>(mut self, operation: impl FnOnce(&mut Group) -> Result<T>) -> Result<T> {
        let root = self.group.root();
        let id = self.group.id();
        let result = operation(&mut self.group);
        if self.group.is_fenced() || self.group.root() != root || self.group.id() != id {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(
                "geometry expansion fenced; reopen authoritative members".into(),
            ));
        }
        if result.is_ok() {
            self.closed = true;
            return self.inner.finish_online_commit(&self.group, result, None);
        }
        result
    }
    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        match self.group.rollback_uncommitted() {
            Ok(()) => Ok(()),
            Err(error) => {
                self.inner.fenced.store(true, Ordering::Release);
                Err(error)
            }
        }
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        self.group.writer_revocation(false);
        let _ = self.rollback();
        if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
        }
    }
}
