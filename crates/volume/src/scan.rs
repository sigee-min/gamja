//! Bounded cursor-paginated prefix-scan iterator over [`Snapshot`] and custom page fetchers.

use crate::{Scan, Snapshot, tree::ScanPage};
use model::{Error, Result};
use std::ops::ControlFlow;

/// Default maximum page size for bounded cursor-paginated prefix scans.
pub const SCAN_PAGE: usize = crate::tree::MAX_SCAN;

/// Borrow a [`ScanPage`] from a paged scan result (e.g. [`Scan`] or [`ScanPage`]).
pub trait AsScanPage {
    /// Borrow the underlying [`ScanPage`].
    fn as_scan_page(&self) -> &ScanPage;

    /// Truncate the page to the leading `len` matching entries and clear `next_cursor`
    /// when a fetched page crosses the requested prefix boundary.
    fn truncate_to_prefix(&mut self, len: usize);
}

impl AsScanPage for Scan {
    fn as_scan_page(&self) -> &ScanPage {
        self
    }

    fn truncate_to_prefix(&mut self, len: usize) {
        self.truncate_to_prefix_boundary(len);
    }
}

impl AsScanPage for ScanPage {
    fn as_scan_page(&self) -> &ScanPage {
        self
    }

    fn truncate_to_prefix(&mut self, len: usize) {
        self.entries.truncate(len);
        self.next_cursor = None;
    }
}

/// Page source abstraction for [`PageCursorIter`], implemented for all
/// `FnMut(Option<&[u8]>, usize) -> Result<P>` closures and [`SnapshotPageFetcher`].
pub trait PageFetcher<P> {
    /// Fetch the next page strictly after `after`, bounded by `limit` entries.
    fn fetch_page(&mut self, after: Option<&[u8]>, limit: usize) -> Result<P>;
}

impl<P, F> PageFetcher<P> for F
where
    F: FnMut(Option<&[u8]>, usize) -> Result<P>,
{
    fn fetch_page(&mut self, after: Option<&[u8]>, limit: usize) -> Result<P> {
        self(after, limit)
    }
}

/// Zero-allocation snapshot prefix page fetcher backing [`PageCursorIter::snapshot`].
pub struct SnapshotPageFetcher<'a> {
    snap: &'a Snapshot,
    prefix: &'a [u8],
}

impl PageFetcher<Scan> for SnapshotPageFetcher<'_> {
    fn fetch_page(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snap.scan_prefix(self.prefix, after, limit)
    }
}

/// Canonical bounded cursor-paginated prefix-scan iterator.
///
/// Handles `may_contain_prefix` fast-path skipping, exact prefix boundary termination,
/// non-advancing cursor corruption detection, zero-copy `visit` / `visit_until` traversal,
/// page-by-page `next_page` batching, and standard `Iterator` consumption.
pub struct PageCursorIter<'p, P, F> {
    prefix: &'p [u8],
    page_size: usize,
    cursor: Option<Vec<u8>>,
    done: bool,
    fetch: F,
    current: Option<P>,
    offset: usize,
}

impl<'a> PageCursorIter<'a, Scan, SnapshotPageFetcher<'a>> {
    /// Construct a bounded [`PageCursorIter`] over `snap` for `prefix`,
    /// short-circuiting in `O(1)` when `snap.may_contain_prefix(prefix)` is `false`.
    pub fn snapshot(snap: &'a Snapshot, prefix: &'a [u8], page_size: usize) -> Self {
        let mut iter = Self::from_fetcher(prefix, page_size, SnapshotPageFetcher { snap, prefix });
        if !snap.may_contain_prefix(prefix) {
            iter.done = true;
        }
        iter
    }
}

impl<'p, P, F> PageCursorIter<'p, P, F>
where
    P: AsScanPage,
    F: PageFetcher<P>,
{
    /// Construct a [`PageCursorIter`] backed by any [`PageFetcher`] (or closure).
    ///
    /// `page_size` is clamped to `1..=SCAN_PAGE`.
    pub fn from_fetcher(prefix: &'p [u8], page_size: usize, fetch: F) -> Self {
        Self {
            prefix,
            page_size: page_size.clamp(1, SCAN_PAGE),
            cursor: None,
            done: false,
            fetch,
            current: None,
            offset: 0,
        }
    }

    fn validate_cursor_progress(&mut self, candidate: Option<&[u8]>) -> Result<()> {
        if let (Some(prev), Some(curr)) = (self.cursor.as_deref(), candidate)
            && curr <= prev
        {
            self.done = true;
            return Err(Error::Corruption("non-advancing prefix scan cursor".into()));
        }
        Ok(())
    }

    fn record_next_cursor(&mut self, scan_page: &ScanPage) -> Result<bool> {
        self.validate_cursor_progress(scan_page.next_cursor.as_deref())?;
        let next = scan_page.next_cursor.clone();
        let has_more = next.is_some();
        self.cursor = next;
        Ok(has_more)
    }

    fn advance_page(&mut self) -> Result<bool> {
        if self.done {
            return Ok(false);
        }
        let page = self
            .fetch
            .fetch_page(self.cursor.as_deref(), self.page_size)?;
        let scan_page = page.as_scan_page();
        if scan_page.entries.is_empty() || !scan_page.entries[0].0.starts_with(self.prefix) {
            self.done = true;
            return Ok(false);
        }
        let _ = self.record_next_cursor(scan_page)?;
        self.current = Some(page);
        self.offset = 0;
        Ok(true)
    }

    fn ensure_entry_ready(&mut self) -> Result<bool> {
        loop {
            if self.done {
                return Ok(false);
            }
            if let Some(page_ref) = self.current.as_ref() {
                let page = page_ref.as_scan_page();
                if self.offset < page.entries.len() {
                    if !page.entries[self.offset].0.starts_with(self.prefix) {
                        self.done = true;
                        self.current = None;
                        self.offset = 0;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                let finished = page.next_cursor.is_none();
                self.current = None;
                self.offset = 0;
                if finished {
                    self.done = true;
                    return Ok(false);
                }
            }
            if !self.advance_page()? {
                return Ok(false);
            }
        }
    }

    /// Fetch the next bounded page of entries matching `prefix` for batch-oriented callers.
    ///
    /// Enforces the exact same prefix boundary as item iteration: entries at or after the first
    /// non-matching key are truncated from the returned page, its `next_cursor` is cleared,
    /// `self.cursor` advances to the final matching key, and subsequent calls return `Ok(None)`.
    pub fn next_page(&mut self) -> Result<Option<P>> {
        if self.done {
            return Ok(None);
        }
        self.current = None;
        self.offset = 0;
        let mut page = self
            .fetch
            .fetch_page(self.cursor.as_deref(), self.page_size)?;
        let (matching_len, total_len) = {
            let scan_page = page.as_scan_page();
            let matching_len = scan_page
                .entries
                .iter()
                .take_while(|(k, _)| k.starts_with(self.prefix))
                .count();
            (matching_len, scan_page.entries.len())
        };
        if matching_len == 0 {
            self.done = true;
            return Ok(None);
        }
        if matching_len < total_len {
            let last_matching_key = {
                let scan_page = page.as_scan_page();
                self.validate_cursor_progress(scan_page.next_cursor.as_deref())?;
                let last_key = scan_page.entries[matching_len - 1].0.as_slice();
                self.validate_cursor_progress(Some(last_key))?;
                last_key.to_vec()
            };
            self.cursor = Some(last_matching_key);
            self.done = true;
            page.truncate_to_prefix(matching_len);
            return Ok(Some(page));
        }
        let has_more = {
            let scan_page = page.as_scan_page();
            let last_key = scan_page.entries[matching_len - 1].0.as_slice();
            self.validate_cursor_progress(Some(last_key))?;
            self.record_next_cursor(scan_page)?
        };
        if !has_more {
            self.done = true;
        }
        Ok(Some(page))
    }

    /// Visit matching `(key, value)` pairs by borrowed slice until completion or `ControlFlow::Break`.
    pub fn visit_until<R>(
        &mut self,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<R>>,
    ) -> Result<Option<R>> {
        while self.ensure_entry_ready()? {
            let Some(page_ref) = self.current.as_ref() else {
                break;
            };
            let (key, val) = &page_ref.as_scan_page().entries[self.offset];
            self.offset += 1;
            if let ControlFlow::Break(res) = visit(key, val)? {
                return Ok(Some(res));
            }
        }
        Ok(None)
    }

    /// Visit every matching `(key, value)` pair by borrowed slice until completion or error.
    pub fn visit(&mut self, mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let _ = self.visit_until(|key, val| {
            visit(key, val)?;
            Ok(ControlFlow::<()>::Continue(()))
        })?;
        Ok(())
    }
}

impl<'p, P, F> Iterator for PageCursorIter<'p, P, F>
where
    P: AsScanPage,
    F: PageFetcher<P>,
{
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.ensure_entry_ready() {
            Ok(true) => {
                let page_ref = self.current.as_ref()?;
                let entry = page_ref.as_scan_page().entries[self.offset].clone();
                self.offset += 1;
                Some(Ok(entry))
            }
            Ok(false) => None,
            Err(err) => {
                self.done = true;
                self.current = None;
                Some(Err(err))
            }
        }
    }
}

