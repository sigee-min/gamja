//! Tree pages promised to accepted data that the tree does not hold yet.

use std::{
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
    tree::{Mutation, Tree},
};

/// Claimed pages against the limit the writer last published. Claiming takes no lock.
#[derive(Default)]
pub(crate) struct PageClaims {
    claimed: AtomicU64,
    /// Writable pages beyond the fixed floors: what claims may add up to.
    limit: AtomicU64,
    /// Claims, floors and a margin of the same size were not covered.
    short: AtomicBool,
    /// Claims ended with no commit, which no commit count announces.
    abandoned: AtomicBool,
}

impl PageClaims {
    pub(crate) fn publish(&self, group: &Group) -> Result<()> {
        let writable = group.writable_pages()?;
        let floor = group.page_floors().total();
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

    pub(super) fn fits(&self, pages: u64) -> bool {
        pages == 0 || self.claimed().saturating_add(pages) <= self.limit.load(Ordering::SeqCst)
    }

    /// Refuse before anything is written.
    pub(super) fn claim(&self, pages: u64) -> Result<()> {
        if pages == 0 {
            return Ok(());
        }
        self.claimed
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |claimed| {
                claimed
                    .checked_add(pages)
                    .filter(|next| *next <= self.limit.load(Ordering::SeqCst))
            })
            .map(drop)
            .map_err(|_| Error::segment_reserve_exhausted())
    }

    /// Account for data that was accepted before this open.
    pub(super) fn claim_recovered(&self, pages: u64) {
        self.claimed.fetch_add(pages, Ordering::SeqCst);
    }

    pub(super) fn release(&self, pages: u64) {
        self.claimed.fetch_sub(pages, Ordering::SeqCst);
    }

    /// Release what a flushed chunk's rows claimed, out of the `held` claim of its
    /// epoch: the commit already published a limit without their pages. Rounded down
    /// per chunk, so what stays claimed covers every row not yet in the tree.
    pub(super) fn release_flushed(&self, held: &AtomicU64, chunk: &[Mutation<'_>]) {
        let cost = chunk
            .iter()
            .filter_map(|m| Some(Tree::row_cost(m.key.len(), m.value?.len(), 1)))
            .sum();
        let rows = Tree::pages_for(cost).saturating_sub(1);
        let pages = rows.min(held.load(Ordering::SeqCst));
        held.fetch_sub(pages, Ordering::SeqCst);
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

impl PageReserve {
    pub fn pages(&self) -> u64 {
        self.pages
    }

    /// One atomic step; refused without writing anything.
    pub fn grow(&mut self, pages: u64) -> Result<()> {
        self.claims.claim(pages)?;
        self.pages += pages;
        Ok(())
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
