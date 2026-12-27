//! Tree pages promised to accepted data that the tree does not hold yet.

use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::{
    Error, Result, Store,
    device::{Group, PageFloors},
    journal::approval::ProjectionOrigin,
    transaction::{Transaction, fenced},
};

/// The claim of one frozen epoch while its rows reach the tree.
pub(crate) struct EpochClaim {
    /// Pages held when the epoch was frozen.
    pub(super) total: u64,
    /// Remaining growth, including pages returned by earlier chunks.
    pub(super) held: AtomicU64,
}

/// Claimed pages against the limit the writer last published. Claiming takes no lock.
#[derive(Default)]
pub(crate) struct PageClaims {
    claimed: AtomicU64,
    /// Writable pages beyond the fixed floors: what claims may add up to.
    limit: AtomicU64,
    /// Physical page window for the tree split bound.
    capacity: AtomicU64,
    /// The floor kept for removals.
    removal: AtomicU64,
    /// Claims, floors and a margin of the same size were not covered.
    short: AtomicBool,
    /// Claims ended with no commit, which no commit count announces.
    abandoned: AtomicBool,
}

impl PageClaims {
    pub(crate) fn publish(&self, group: &Group) -> Result<()> {
        let writable = group.writable_pages()?;
        let floors = group.page_floors();
        self.capacity
            .store(group.page_capacity(), Ordering::Release);
        let floor = floors.total();
        self.removal.store(floors.removal, Ordering::SeqCst);
        self.limit
            .store(writable.saturating_sub(floor), Ordering::SeqCst);
        self.short
            .store(self.is_short(writable, floor), Ordering::Release);
        Ok(())
    }

    pub(crate) fn is_short(&self, writable: u64, floor: u64) -> bool {
        writable < self.claimed().saturating_add(2 * floor)
    }

    /// Pages were short at the last publication.
    pub(crate) fn marked_short(&self) -> bool {
        self.short.load(Ordering::Acquire)
    }

    pub(crate) fn take_abandoned(&self) -> bool {
        self.abandoned.swap(false, Ordering::AcqRel)
    }

    /// Release claims for data that was not written.
    pub(super) fn abandon(&self, pages: u64) {
        if pages != 0 {
            self.release(pages);
            self.abandoned.store(true, Ordering::Release);
        }
    }

    pub(crate) fn claimed(&self) -> u64 {
        self.claimed.load(Ordering::SeqCst)
    }

    /// Removals may use the floor kept for them, so that a full store can be emptied.
    fn limit(&self, removal: bool) -> u64 {
        let kept = if removal {
            self.removal.load(Ordering::SeqCst)
        } else {
            0
        };
        self.limit.load(Ordering::SeqCst).saturating_add(kept)
    }

    pub(super) fn fits(&self, pages: u64, removal: bool) -> bool {
        pages == 0 || self.claimed().saturating_add(pages) <= self.limit(removal)
    }

    /// Refuse before anything is written.
    pub(super) fn claim(&self, pages: u64, removal: bool) -> Result<()> {
        if pages == 0 {
            return Ok(());
        }
        self.claimed
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |claimed| {
                claimed
                    .checked_add(pages)
                    .filter(|next| *next <= self.limit(removal))
            })
            .map(drop)
            .map_err(|_| Error::segment_reserve_exhausted())
    }

    /// While a root is being folded the active epoch is priced for any
    /// resulting tree. Try to reserve the difference from free pages. If
    /// space is tight the writer waits and replans on the installed root.
    pub(super) fn reserve_projection_room(&self, pages: u64, folding: bool) -> bool {
        let mut reserve = PROJECTION.take();
        let fits = reserve.as_mut().is_none_or(|held| {
            !std::ptr::eq(self, &*held.claims)
                || pages <= held.pages
                || (folding && held.grow(pages - held.pages).is_ok())
        });
        PROJECTION.set(reserve);
        fits
    }

    pub(super) fn prepare_projection(&self, pages: u64) -> Result<()> {
        let reserve = PROJECTION.take();
        let result = if let Some(held) = &reserve
            && std::ptr::eq(self, &*held.claims)
        {
            if pages > held.pages {
                Err(Error::segment_reserve_exhausted())
            } else {
                Ok(())
            }
        } else {
            // Accepted data is never refused for claimed pages.
            self.claim_recovered(pages);
            Ok(())
        };
        PROJECTION.set(reserve);
        result
    }

    pub(super) fn finish_projection(&self, pages: u64, success: bool) {
        let mut reserve = PROJECTION.take();
        if let Some(held) = &mut reserve
            && std::ptr::eq(self, &*held.claims)
        {
            if success {
                held.pages -= pages;
                held.projection.take();
            }
        } else if !success {
            self.abandon(pages);
        }
        PROJECTION.set(reserve);
    }

    /// Account for data already accepted, whatever the limit is.
    pub(super) fn claim_recovered(&self, pages: u64) {
        self.claimed.fetch_add(pages, Ordering::SeqCst);
    }

    /// Claim every page that is free; how many those were.
    pub(super) fn claim_free(&self) -> u64 {
        let limit = self.limit(false);
        let held = self
            .claimed
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |claimed| {
                (claimed < limit).then_some(limit)
            });
        held.map_or(0, |claimed| limit - claimed)
    }

    pub(super) fn release(&self, pages: u64) {
        self.claimed.fetch_sub(pages, Ordering::SeqCst);
    }

    /// Reserve net shrinkage before any retired page can become writable.
    pub(crate) fn retain_shrinkage(&self, claim: &EpochClaim, pages: u64) {
        self.claimed.fetch_add(pages, Ordering::SeqCst);
        claim.held.fetch_add(pages, Ordering::SeqCst);
    }

    /// After publishing the lower limit, spend growth from this epoch alone.
    pub(crate) fn release_flushed(&self, claim: &EpochClaim, grown: u64) {
        let pages = grown.min(claim.held.load(Ordering::SeqCst));
        claim.held.fetch_sub(pages, Ordering::SeqCst);
        self.release(pages);
    }

    /// A commit that adds to the live set must leave every claim and floor whole;
    /// one that does not may use the floor kept for removals.
    pub(crate) fn admit_commit(
        &self,
        writable: u64,
        floors: PageFloors,
        grows: bool,
    ) -> Result<()> {
        let floor = if grows {
            floors.total()
        } else {
            floors.total() - floors.removal
        };
        // A projected command may commit a bounded purge cut through the
        // ordinary CoW writer. Its own journal credit already covers that cut.
        let projection = PROJECTION.take();
        let credit = projection
            .as_ref()
            .filter(|held| std::ptr::eq(self, &*held.claims))
            .map_or(0, |held| held.pages);
        PROJECTION.set(projection);
        if writable < self.claimed().saturating_sub(credit).saturating_add(floor) {
            return Err(Error::segment_reserve_exhausted());
        }
        Ok(())
    }
}

/// Pages held for accepted data until a reserved commit writes it. Dropping it
/// releases them. It lives in memory: after a reopen the owner claims again.
pub struct PageReserve {
    origin: Option<ProjectionOrigin>,
    claims: Arc<PageClaims>,
    projection: Option<crate::transaction::overlay_wal::Projection>,
    pages: u64,
}

// Approval callbacks are synchronous. Only an approved commit on this thread
// and in this Store can take from the record currently being projected.
thread_local! {
    static PROJECTION: Cell<Option<PageReserve>> = const { Cell::new(None) };
}

impl PageReserve {
    pub(crate) fn take_projection(&mut self, other: &mut Self) {
        self.projection = other.projection.take();
    }

    pub(crate) fn projecting() -> Option<ProjectionOrigin> {
        let held = PROJECTION.take();
        let origin = held.as_ref().and_then(|r| r.origin.clone());
        PROJECTION.set(held);
        origin
    }
    pub(super) fn check_projection(
        claims: &PageClaims,
        key: &[u8],
        value: &[u8],
        edits: &[crate::KvOp<'_>],
    ) -> Result<()> {
        let mut held = PROJECTION.take();
        let valid = (|| {
            let h = held
                .as_mut()
                .filter(|h| std::ptr::eq(claims, &*h.claims))
                .ok_or_else(|| Error::conflict("projection claim"))?;
            let Some(mark) = &h.origin else {
                return Err(Error::conflict("projection origin"));
            };
            if mark.key() != key {
                return Err(Error::conflict("approval projection key"));
            }
            if mark.value() != value
                && (!edits.is_empty() || value != ProjectionOrigin::declined_value(mark.value())?)
            {
                return Err(Error::conflict("approval projection binding"));
            }
            if let Some(p) = &mut h.projection {
                p.journal_backed =
                    mark.inline_batch()? && edits.iter().all(|op| !op.key().starts_with(&[0x80]));
            }
            Ok(())
        })();
        PROJECTION.set(held);
        valid
    }

    pub(super) fn with_projection<T>(
        claims: &PageClaims,
        apply: impl FnOnce(Option<&mut crate::transaction::overlay_wal::Projection>) -> T,
    ) -> T {
        let mut held = PROJECTION.take();
        let result = apply(
            held.as_mut()
                .filter(|h| std::ptr::eq(claims, &*h.claims))
                .and_then(|h| h.projection.as_mut()),
        );
        PROJECTION.set(held);
        result
    }

    pub(crate) fn split(&mut self, pages: u64) -> Self {
        self.pages -= pages;
        Self {
            claims: self.claims.clone(),
            projection: None,
            origin: None,
            pages,
        }
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        debug_assert!(Arc::ptr_eq(&self.claims, &other.claims));
        self.pages += std::mem::take(&mut other.pages);
    }

    pub(crate) fn project(
        mut self,
        origin: Option<ProjectionOrigin>,
        apply: impl FnOnce() -> Result<()>,
        restore: impl FnMut(Self),
    ) -> Result<()> {
        struct Scope<F: FnMut(PageReserve)> {
            previous: Option<PageReserve>,
            restore: F,
        }
        impl<F: FnMut(PageReserve)> Drop for Scope<F> {
            fn drop(&mut self) {
                if let Some(rest) = PROJECTION.replace(self.previous.take()) {
                    (self.restore)(rest);
                }
            }
        }
        self.origin = origin;
        let _scope = Scope {
            previous: PROJECTION.replace(Some(self)),
            restore,
        };
        apply()?;
        if let Some(mut rest) = PROJECTION.take() {
            rest.spend();
        }
        Ok(())
    }

    pub fn pages(&self) -> u64 {
        self.pages
    }

    /// One atomic step; refused without writing anything.
    pub fn grow(&mut self, pages: u64) -> Result<()> {
        self.claims.claim(pages, false)?;
        self.pages += pages;
        Ok(())
    }

    /// Release part of the claim, for data a commit has written or nothing will write.
    pub(crate) fn release(&mut self, pages: u64) {
        let pages = pages.min(self.pages);
        self.pages -= pages;
        self.claims.release(pages);
    }

    pub(crate) fn overcommitted(&self) -> bool {
        self.claims.claimed() > self.claims.limit(false)
    }

    pub(crate) fn fits(&self, pages: u64) -> bool {
        self.claims.fits(pages, false)
    }

    pub(crate) fn spend(&mut self) {
        self.claims.release(std::mem::take(&mut self.pages));
    }
}

impl Drop for PageReserve {
    fn drop(&mut self) {
        self.claims.abandon(self.pages);
    }
}

impl Store {
    /// Admission holds no Store lock while an active reclaim walk finishes.
    pub fn wait_approval_walk(&self, deadline: std::time::Instant) -> Result<()> {
        let bg = &self.inner.delta_overlay.bg_flush;
        if let Some(walk) = bg.running_walk() {
            bg.wait_walk(walk, deadline);
            self.reclaim_pages_if_short()?;
        }
        Ok(())
    }

    pub(crate) fn approval_plan(
        &self,
        edits: &mut Vec<(&[u8], Option<usize>)>,
    ) -> Result<(u64, crate::tree::demand::Plan)> {
        use crate::tree::demand::{Plan, coalesce};
        let memory = self.reserve_memory(Plan::memory(edits.len()))?;
        coalesce(edits);
        let view = self.tree_view()?;
        let generation = view.generation();
        let plan = Plan::read::<true>(
            &view,
            view.tree,
            generation,
            Default::default(),
            edits.iter().copied(),
            memory,
        )?;
        if view.is_pin_revoked() {
            return Err(Error::ResourceExhausted(
                "approval tree view changed".into(),
            ));
        }
        Ok((generation, plan))
    }

    /// Price journal edits on the owning tree before appending a proof.
    pub fn growth_pages(&self, growth: &crate::tree::Growth) -> Result<u64> {
        let view = self.tree_view()?;
        let capacity = self
            .inner
            .delta_overlay
            .claims
            .capacity
            .load(Ordering::Acquire);
        growth.pages(&view, view.root(), capacity)
    }

    /// Claim tree pages for data about to be accepted outside the tree.
    pub(crate) fn reserve_projection(&self, body: usize, added: usize) -> Result<PageReserve> {
        let mut reserve = self.reserve_pages(0)?;
        if body <= self.overlay_wal_body_limit() {
            let attempt = || {
                let state = self.inner.delta_overlay.lock_state(&self.inner)?;
                state.wal.try_reserve(body, added, state.charged())
            };
            reserve.projection = attempt()?;
            if reserve.projection.is_none() {
                // A full ring blocks admission before the ordinary overlay writer
                // can checkpoint it. Release the state lock before flushing.
                self.flush_delta_overlay()?;
                reserve.projection = Some(
                    attempt()?
                        .ok_or_else(|| Error::resource_exhausted("approval overlay capacity"))?,
                );
            }
        }
        Ok(reserve)
    }

    pub fn reserve_pages(&self, pages: u64) -> Result<PageReserve> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut reserve = PageReserve {
            claims: Arc::clone(&self.inner.delta_overlay.claims),
            projection: None,
            origin: None,
            pages: 0,
        };
        reserve.grow(pages)?;
        Ok(reserve)
    }

    /// A write transaction that may use every floor, for data already accepted.
    /// Committing it releases `reserve`.
    pub fn begin_write_reserved<'a>(
        &'a self,
        reserve: &'a mut PageReserve,
        timeout: Duration,
    ) -> Result<Transaction<'a>> {
        let mut transaction = self.begin_write_wait(timeout)?;
        transaction.use_reserve(reserve);
        Ok(transaction)
    }
}
