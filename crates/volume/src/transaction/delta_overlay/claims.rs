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
    transaction::{Transaction, fenced},
    tree::Tree,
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

    /// The approved WAL epoch now owns its tree count. Transfer the matching
    /// record's pages first, accounting only for growth beyond its estimate.
    pub(super) fn claim_projected(&self, pages: u64) {
        let mut reserve = PROJECTION.take();
        let mut needed = pages;
        if let Some(held) = &mut reserve
            && std::ptr::eq(self, &*held.claims)
        {
            let shared = pages.min(held.pages);
            held.pages -= shared;
            needed -= shared;
        }
        PROJECTION.set(reserve);
        self.claim_recovered(needed);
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
        if writable < self.claimed().saturating_add(floor) {
            return Err(Error::segment_reserve_exhausted());
        }
        Ok(())
    }
}

/// Pages to claim for `rows` rows with adjacent keys, one for a single row: their
/// values, long keys and new leaves. Copies of the branch pages above them are not
/// included; every commit's scratch floor holds those.
pub fn row_pages(key_len: usize, value_len: usize, rows: usize) -> u64 {
    Tree::pages_for(Tree::row_cost(key_len, value_len, rows)).saturating_add(1)
}

/// Pages held for accepted data until a reserved commit writes it. Dropping it
/// releases them. It lives in memory: after a reopen the owner claims again.
pub struct PageReserve {
    claims: Arc<PageClaims>,
    pages: u64,
}

// Approval callbacks are synchronous. Only an approved commit on this thread
// and in this Store can take from the record currently being projected.
thread_local! {
    static PROJECTION: Cell<Option<PageReserve>> = const { Cell::new(None) };
}

impl PageReserve {
    pub(crate) fn split(&mut self, pages: u64) -> Self {
        self.pages -= pages;
        Self {
            claims: self.claims.clone(),
            pages,
        }
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        debug_assert!(Arc::ptr_eq(&self.claims, &other.claims));
        self.pages += std::mem::take(&mut other.pages);
    }

    pub(crate) fn project(
        self,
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

    /// Hold exactly `pages` for data accepted earlier, whatever the limit is now.
    pub(crate) fn set_accepted(&mut self, pages: u64) {
        self.claims
            .claim_recovered(pages.saturating_sub(self.pages));
        self.claims.release(self.pages.saturating_sub(pages));
        self.pages = pages;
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
    /// Claim tree pages for data about to be accepted outside the tree.
    pub fn reserve_pages(&self, pages: u64) -> Result<PageReserve> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut reserve = PageReserve {
            claims: Arc::clone(&self.inner.delta_overlay.claims),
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
