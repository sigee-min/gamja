//! Prefix and full-range scan execution merging persisted B-tree cursors with delta overlays.

use std::ops::Bound;

use super::{
    ALLOCATION_OVERHEAD, Scan,
    cursor::{
        PrefixScanState, finalize_scan, is_bounded_range_empty, materialize_candidate,
        merge_scan_rows, next_row, next_row_where, prefix_overlay_iter, push_scan_row,
        reserve_scan_lease, retain_row, validate_scan_bounds,
    },
};
use crate::{
    Error, Result,
    budget::{Class, Lease},
    page::PageRead,
    transaction::{Inner, Row, delta_overlay::OverlaySnapshot, read::Snapshot},
    tree::{self, Tree},
};

pub(in crate::transaction) fn collect_scan_prefix(
    snapshot: &Snapshot,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
    limit: usize,
) -> Result<Scan> {
    let filter = &snapshot.filter;
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    validate_scan_bounds(
        prefix,
        cursor,
        opposite,
        limit,
        "raw scan must contain 1..=128 entries",
    )?;
    let tree_may_have = if prefix.is_empty() {
        !filter.is_empty()
    } else {
        filter.may_contain_prefix(prefix)
    };
    let empty_range = is_bounded_range_empty(prefix, cursor, opposite, reverse);
    if empty_range || (!overlay.has_live_prefix(prefix) && !tree_may_have) {
        let lease = inner.reserve(ALLOCATION_OVERHEAD, Class::General)?;
        return Ok(Scan {
            page: tree::ScanPage {
                entries: Vec::new(),
                next_cursor: None,
            },
            _lease: lease,
        });
    }

    let mut lease = reserve_scan_lease(inner, limit)?;
    let mut entries = Vec::with_capacity(limit);
    let max_result_bytes = inner.budget.limits().max_result_bytes;
    let mut state = PrefixScanState {
        prefix,
        cursor,
        opposite,
        reverse,
        limit,
        max_result_bytes,
        lease: &mut lease,
        entries: &mut entries,
    };

    let more = if !tree_may_have {
        scan_prefix_overlay_only(inner, overlay, &mut state)?
    } else if overlay.is_empty() {
        scan_prefix_tree_only(snapshot, &mut state)?
    } else {
        scan_prefix_merged(snapshot, &mut state)?
    };

    finalize_scan(lease, entries, more, max_result_bytes)
}

fn scan_prefix_overlay_only(
    inner: &Inner,
    overlay: &OverlaySnapshot,
    state: &mut PrefixScanState<'_>,
) -> Result<bool> {
    let mut overlay_iter = prefix_overlay_iter(
        overlay,
        state.prefix,
        state.cursor,
        state.opposite,
        state.reverse,
    );
    while state.entries.len() < state.limit {
        let Some((key, value)) = overlay_iter.next() else {
            break;
        };
        let row = retain_row(inner, key, value)?;
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit && overlay_iter.next().is_some())
}

fn scan_prefix_tree_only(snapshot: &Snapshot, state: &mut PrefixScanState<'_>) -> Result<bool> {
    let mut cursor = if state.reverse {
        snapshot
            .tree
            .cursor_prefix_reverse(state.prefix, state.cursor)?
    } else {
        snapshot.tree.cursor_prefix(state.prefix, state.cursor)?
    };
    while state.entries.len() < state.limit {
        let Some(candidate) =
            cursor
                .next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |_| true)?
        else {
            break;
        };
        let row = materialize_candidate(snapshot, &snapshot.inner, candidate)?;
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit
        && cursor
            .next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |_| true)?
            .is_some())
}

fn scan_prefix_merged(snapshot: &Snapshot, state: &mut PrefixScanState<'_>) -> Result<bool> {
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    let mut cursor = if state.reverse {
        snapshot
            .tree
            .cursor_prefix_reverse(state.prefix, state.cursor)?
    } else {
        snapshot.tree.cursor_prefix(state.prefix, state.cursor)?
    };
    let overlay_iter = prefix_overlay_iter(
        overlay,
        state.prefix,
        state.cursor,
        state.opposite,
        state.reverse,
    );
    let next_stored = |cur: &mut tree::Cursor| -> Result<Option<tree::RowCandidate>> {
        cur.next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |key| {
            !overlay.contains_key(key)
        })
    };
    let already_more = merge_scan_rows(
        inner,
        overlay_iter,
        || next_stored(&mut cursor),
        |c| c.key.as_slice(),
        |c| materialize_candidate(snapshot, inner, c),
        state.reverse,
        state.limit,
        state.max_result_bytes,
        state.lease,
        state.entries,
    )?;
    Ok(already_more || (state.entries.len() == state.limit && next_stored(&mut cursor)?.is_some()))
}

pub(in crate::transaction) fn collect_scan(
    tree: &Tree,
    overlay: &OverlaySnapshot,
    reader: &impl PageRead,
    inner: &Inner,
    after: Option<&[u8]>,
    limit: usize,
    reverse: bool,
) -> Result<Scan> {
    validate_scan_bounds(
        &[],
        after,
        Bound::Unbounded,
        limit,
        "raw scan must contain 1..=128 entries",
    )?;
    let max_result_bytes = inner.budget.limits().max_result_bytes;
    let mut lease = reserve_scan_lease(inner, limit)?;
    let mut entries = Vec::with_capacity(limit);
    let mut cursor = if reverse {
        tree.cursor_reverse(after)?
    } else {
        tree.cursor(after)?
    };
    let more = if overlay.is_empty() {
        while entries.len() < limit {
            let Some(row) = next_row(reader, inner, &mut cursor)? else {
                break;
            };
            push_scan_row(&mut lease, &mut entries, row, max_result_bytes)?;
        }
        entries.len() == limit && next_row(reader, inner, &mut cursor)?.is_some()
    } else {
        let already_more = merge_scan_rows(
            inner,
            overlay.range_scan(after, reverse),
            || next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key)),
            Row::key,
            Ok,
            reverse,
            limit,
            max_result_bytes,
            &mut lease,
            &mut entries,
        )?;
        already_more
            || (entries.len() == limit
                && next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?
                    .is_some())
    };
    finalize_scan(lease, entries, more, max_result_bytes)
}

/// Reusable bounded prefix-scan cursor bound to one immutable [`Snapshot`].
/// Preserves the active B+Tree leaf cursor between pages so small slices do not
/// re-walk from the root or re-decode the same leaf page.
pub struct PrefixPageCursor {
    snapshot: Snapshot,
    prefix: Vec<u8>,
    tree_cursor: Option<tree::Cursor>,
    pending_stored: Option<tree::RowCandidate>,
    after: Option<Vec<u8>>,
    initialized: bool,
    finished: bool,
    lease: Option<Lease>,
}

impl PrefixPageCursor {
    pub fn new(snapshot: Snapshot, prefix: &[u8]) -> Result<Self> {
        if prefix.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument(
                "prefix exceeds maximum tree key length".into(),
            ));
        }
        snapshot.check_pin()?;
        Ok(Self {
            snapshot,
            prefix: prefix.to_vec(),
            tree_cursor: None,
            pending_stored: None,
            after: None,
            initialized: false,
            finished: false,
            lease: None,
        })
    }

    fn reset(&mut self) {
        self.tree_cursor = None;
        self.pending_stored = None;
        self.lease = None;
        self.after = None;
        self.initialized = false;
        self.finished = false;
    }

    fn finish(&mut self) {
        self.tree_cursor = None;
        self.pending_stored = None;
        self.lease = None;
        self.finished = true;
    }

    fn set_after(slot: &mut Option<Vec<u8>>, key: &[u8]) {
        match slot {
            Some(buf) => {
                buf.clear();
                buf.extend_from_slice(key);
            }
            None => *slot = Some(key.to_vec()),
        }
    }

    /// Visit at most `limit` live entries under the cursor's prefix strictly after `after`,
    /// returning `(visited_count, next_after)`.
    pub fn visit_page(
        &mut self,
        after: Option<&[u8]>,
        limit: usize,
        mut visit: impl FnMut(&Snapshot, &[u8], &[u8]) -> Result<()>,
    ) -> Result<(usize, Option<Vec<u8>>)> {
        let result = (|| {
            if let Some(key) = after
                && key.len() > tree::MAX_KEY_BYTES
            {
                return Err(Error::InvalidArgument(
                    "cursor exceeds maximum tree key length".into(),
                ));
            }
            self.snapshot.check_pin()?;
            if limit == 0 {
                return Ok((0, after.map(<[u8]>::to_vec)));
            }
            if !self.initialized || after != self.after.as_deref() {
                self.reset();
                self.after = after.map(<[u8]>::to_vec);
                self.initialized = true;
            }
            if self.finished {
                return Ok((0, None));
            }
            self.visit_page_inner(limit, &mut visit)
        })();
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn visit_page_inner(
        &mut self,
        limit: usize,
        visit: &mut impl FnMut(&Snapshot, &[u8], &[u8]) -> Result<()>,
    ) -> Result<(usize, Option<Vec<u8>>)> {
        let snapshot = &self.snapshot;
        let overlay = &snapshot.overlay;
        let inner = &snapshot.inner;
        let tree_may_have = if self.prefix.is_empty() {
            !snapshot.filter.is_empty()
        } else {
            snapshot.filter.may_contain_prefix(&self.prefix)
        };
        if !overlay.has_live_prefix(&self.prefix) && !tree_may_have {
            self.finish();
            return Ok((0, None));
        }
        if self.lease.is_none() {
            self.lease = Some(crate::transaction::read::reserve_cursor(inner)?);
        }
        if tree_may_have && self.tree_cursor.is_none() {
            self.tree_cursor = Some(
                snapshot
                    .tree
                    .cursor_prefix(&self.prefix, self.after.as_deref())?,
            );
        }
        let has_overlay = !overlay.is_empty();
        let start_after = self.after.take();
        let mut last_key: Option<Vec<u8>> = None;
        let mut overlay_iter = has_overlay.then(|| {
            prefix_overlay_iter(
                overlay,
                &self.prefix,
                start_after.as_deref(),
                Bound::Unbounded,
                false,
            )
        });
        let mut overlay_next = overlay_iter.as_mut().and_then(Iterator::next);
        let mut scanned = 0usize;
        while scanned < limit {
            if self.pending_stored.is_none()
                && let Some(cur) = self.tree_cursor.as_mut()
            {
                self.pending_stored = cur.next_bounded_candidate_where(
                    snapshot,
                    &self.prefix,
                    Bound::Unbounded,
                    |key| !has_overlay || !overlay.contains_key(key),
                )?;
            }
            let visit_overlay = match (overlay_next, &self.pending_stored) {
                (Some((key, value)), stored)
                    if stored
                        .as_ref()
                        .is_none_or(|cand| key <= cand.key.as_slice()) =>
                {
                    Some((key, value))
                }
                _ => None,
            };
            if let Some((key, value)) = visit_overlay {
                inner.count_key_reads(1);
                Self::set_after(&mut last_key, key);
                visit(snapshot, key, value)?;
                overlay_next = overlay_iter.as_mut().and_then(Iterator::next);
            } else if let Some(cand) = self.pending_stored.take() {
                let row = materialize_candidate(snapshot, inner, cand)?;
                Self::set_after(&mut last_key, &row.key);
                visit(snapshot, &row.key, &row.value)?;
            } else {
                break;
            }
            scanned += 1;
        }
        let more = if scanned < limit {
            false
        } else {
            if self.pending_stored.is_none()
                && let Some(cur) = self.tree_cursor.as_mut()
            {
                self.pending_stored = cur.next_bounded_candidate_where(
                    snapshot,
                    &self.prefix,
                    Bound::Unbounded,
                    |key| !has_overlay || !overlay.contains_key(key),
                )?;
            }
            overlay_next.is_some() || self.pending_stored.is_some()
        };
        drop(overlay_iter);
        self.after = last_key.or(start_after);
        if more {
            Ok((scanned, self.after.clone()))
        } else {
            self.finish();
            Ok((scanned, None))
        }
    }
}
